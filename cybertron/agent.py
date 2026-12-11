"""Agent IA de décision : orchestre ingestion, détection, playbook, explication et audit.

Chaîne pour chaque événement ingéré :
  1. parsing / normalisation (lignes invalides ignorées et comptées) ;
  2. variables sur fenêtres glissantes ;
  3. détection hybride : signatures (prioritaires) puis One-Class SVM et mémoire d'attaques ;
  4. regroupement en incident (une alerte par type d'attaque et par entité) ;
  5. choix du playbook dans la table de décision, puis déclenchement (quarantaine et escalade
     verrouillées en PENDING_HUMAN_VALIDATION ; l'alerte, elle, est immédiate) ;
  6. explication (LLM local ou modèles de phrases) dans le budget de temps restant ;
  7. inscription dans le journal d'audit scellé.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from pathlib import Path
from typing import Iterable

from .config import load_config
from .explainer import Explainer, build_payload
from .features import ML_FEATURES, FeatureEngine, engine_from_config, vector
from .ml import AnomalyDetector
from .parser import LogEvent, ParseStats, parse_lines
from .playbooks import AUTO_EXECUTED, PENDING, SEVERITIES, PlaybookRunner, book_from_config, severity
from .signatures import Detection, SignatureEngine
from .store import Store, utc_now

log = logging.getLogger("cybertron.agent")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # 0 = Critique


class CyberTronAgent:
    def __init__(self, cfg: dict | None = None, store: Store | None = None,
                 detector: AnomalyDetector | None = None, explain: bool = True, real_responses: bool = True):
        """``real_responses=False`` : réponses toujours simulées, quel que soit ``response.mode`` (mesures,
        évaluations, validation croisée : on ne touche jamais au pare-feu pendant un calcul)."""
        self.cfg = cfg or load_config()
        paths = self.cfg["paths"]
        self.store = store or Store(paths["database"], paths["audit_jsonl"])
        self.features = engine_from_config(self.cfg)
        self.signatures = SignatureEngine(self.cfg)
        self.detector = detector if detector is not None else AnomalyDetector.load(paths["models_dir"])
        llm_cfg = dict(self.cfg)
        if not explain:
            llm_cfg = {**self.cfg, "llm": {**self.cfg.get("llm", {}), "enabled": False}}
        self.explainer = Explainer(llm_cfg, known_users=self.features.known_users)
        self.playbooks = book_from_config(self.cfg)
        self.responder = None
        if real_responses and (self.cfg.get("response") or {}).get("mode") == "real":
            from .response import ResponseExecutor
            self.responder = ResponseExecutor(self.cfg, self.store)
        self.runner = PlaybookRunner(self.store, self.playbooks, paths.get("reports_dir"), self.responder)
        self.cooldown = float(self.cfg.get("incidents", {}).get("cooldown_seconds", 600))
        self.sla = float(self.cfg.get("sla", {}).get("response_time_seconds", 5))
        self.parse_stats = ParseStats()
        # Commandes de blocage lancees par CyberTron lui-meme (sudo nft/iptables du compte response.target.user) :
        # deja tracees dans le journal d audit, elles ne doivent pas ouvrir d incident « abus de privileges ».
        target = ((self.cfg.get("response") or {}).get("target") or {})
        self.own_account = str(target.get("user") or "").lower() if self.responder is not None else ""
        self._open: dict[tuple[str, str], tuple[str, float]] = {}
        self.latencies_ms: list[float] = []
        self.counters = {"events": 0, "flagged": 0, "normal_events": 0, "normal_flagged": 0}

    # ------------------------------------------------------------ ingestion
    def ingest_lines(self, lines: Iterable[str], batch_size: int = 200) -> list[dict]:
        """Point d'entrée « flux » : parse puis traite par petits lots."""
        return self.process_stream(list(parse_lines(lines, self.parse_stats)), batch_size)

    def process_stream(self, events: list[LogEvent], batch_size: int = 200) -> list[dict]:
        created: list[dict] = []
        for i in range(0, len(events), batch_size):
            created.extend(self.process_batch(events[i:i + batch_size]))
        return created

    _OWN_CMD = re.compile(r"^(sudo\s+(-n\s+)?)?(/usr)?(/s?bin/)?(nft|iptables)\b")

    def _own_action(self, event: LogEvent) -> bool:
        """Vrai pour une commande de pare-feu lancee par le compte de reponse de CyberTron."""
        if not self.own_account or event.type != "privilege":
            return False
        user = str(event.fields.get("user") or event.raw.get("user") or "").lower()
        cmd = str(event.fields.get("command") or event.raw.get("command") or "").strip()
        return user == self.own_account and bool(self._OWN_CMD.match(cmd))

    def process_batch(self, events: list[LogEvent]) -> list[dict]:
        events = [e for e in events if not self._own_action(e)]
        if not events:
            return []
        t_ingest = time.perf_counter()
        feats = [self.features.compute(e) for e in events]
        vectors = [vector(e.type, f) for e, f in zip(events, feats)]

        scores = [None] * len(events)
        memory = [False] * len(events)
        if self.detector is not None and self.detector.ready:
            for source in ML_FEATURES:
                idx = [i for i, e in enumerate(events) if e.type == source]
                if idx:
                    batch = [vectors[i] for i in idx]
                    hits = self.detector.memory_batch(source, batch) if hasattr(self.detector, "memory_batch") \
                        else [False] * len(idx)
                    for i, s, h in zip(idx, self.detector.score_batch(source, batch), hits):
                        scores[i], memory[i] = float(s), bool(h)

        created = []
        for i, event in enumerate(events):
            self.counters["events"] += 1
            is_normal = event.truth.get("label", "normal") == "normal"
            self.counters["normal_events"] += int(is_normal)

            detections: list[Detection] = self.signatures.evaluate(event.type, feats[i])
            if scores[i] is not None:
                ml_det = self.detector.detection(event.type, feats[i], scores[i], memory[i])
                if ml_det:
                    detections.append(ml_det)
            if not detections:
                continue
            self.counters["flagged"] += 1
            self.counters["normal_flagged"] += int(is_normal)
            # Les signatures (règles connues) priment ; sinon la détection ML la plus sûre
            detections.sort(key=lambda d: (d.source != "signature", -d.confidence))
            incident = self._handle(event, feats[i], vectors[i], detections[0], t_ingest)
            if incident:
                created.append(incident)
        return created

    # ------------------------------------------------------------- décision
    def _handle(self, event: LogEvent, feats: dict, vec: list[float], det: Detection, t_ingest: float) -> dict | None:
        key = (det.attack_type, feats["entity"])
        now = event.ts.timestamp()
        truth = [f"{event.truth.get('label', 'normal')}|{event.truth.get('scenario_id', 'normal')}"] \
            if event.truth else None
        opened = self._open.get(key)
        if opened and now - opened[1] <= self.cooldown and self.store.get_incident(opened[0]):
            self._open[key] = (opened[0], now)
            self.store.touch_incident(opened[0], event.ts_iso, truth, vec)
            self._maybe_upgrade(opened[0], event, det)
            return None

        sev = severity(det.attack_type, det.trigger, det.confidence)
        # Table de décision (config/playbooks.yaml) : règle, détecteur, gravité et impact choisissent le
        # playbook ; la règle retenue dit pourquoi l'action est automatique ou attend un humain.
        impact = self._high_impact(feats["entity_type"], feats["entity"])
        pb, rule = self.playbooks.match(det.attack_type, det.trigger, det.source, sev, det.confidence,
                                        feats["entity_type"], impact)
        dmode, dreason = self.playbooks.decision(pb, rule, risk=round(det.confidence * 100), entity=feats["entity"],
                                                 confidence=det.confidence, trigger=det.trigger, severity=sev)
        incident = {
            "incident_id": f"INC-{uuid.uuid4().hex[:10].upper()}",
            "detected_at": utc_now(), "updated_at": utc_now(),
            "first_event_ts": event.ts_iso, "last_event_ts": event.ts_iso,
            "attack_type": det.attack_type, "entity_type": feats["entity_type"], "entity": feats["entity"],
            "severity": sev,
            "confidence": det.confidence, "detector": det.source, "trigger": det.trigger,
            "playbook": pb["id"], "action_proposed": f"{pb['name']} : {pb['action']}",
            "key_vars": det.key_vars, "feature_vector": [vec], "ml_source": event.type,
            "raw_log": event.raw, "ground_truth": truth,
            "decision_mode": dmode, "decision_reason": dreason,
        }
        status, action = self.runner.trigger(incident)
        latency = (time.perf_counter() - t_ingest) * 1000
        incident.update(status=status, action_taken=action, latency_ms=round(latency, 2))
        self.latencies_ms.append(latency)

        budget = self.sla - (time.perf_counter() - t_ingest) - 0.3
        payload = build_payload(incident, det, pb["name"], action)
        text, mode, meta = self.explainer.explain(payload, budget_seconds=budget)
        incident.update(explanation=text, explanation_mode=mode)
        self.store.add_incident(incident)
        self.runner.after_store(incident)
        self._open[key] = (incident["incident_id"], now)

        self.store.append_audit(
            "detection", incident["incident_id"], raw_log=event.raw,
            detection={"detector": det.source, "trigger": det.trigger, "score": det.score,
                       "threshold": det.threshold, "confidence": det.confidence, "key_vars": det.key_vars,
                       "severity": incident["severity"], "model_version": getattr(self.detector, "version", None),
                       "decision_mode": incident["decision_mode"], "decision_reason": incident["decision_reason"],
                       "llm_input": payload, "llm_meta": {k: v for k, v in meta.items() if k != "prompt"}},
            explanation=text, explanation_mode=mode, action_proposed=incident["action_proposed"],
            action_taken=action, comment=f"décision {incident['decision_mode']} : {incident['decision_reason']}")
        if status == PENDING:
            log.info("%s en attente de validation humaine : %s (%s)", pb["name"], incident["entity"],
                     incident["incident_id"])
        return incident

    def _high_impact(self, entity_type: str, entity: str) -> bool:
        """Action à fort impact métier (compte d'administration, sous-réseau sensible) : validation humaine."""
        hi = (self.cfg.get("decision") or {}).get("high_impact") or {}
        if entity_type == "user":
            return str(entity).lower() in {str(u).lower() for u in hi.get("users") or []}
        from .labnet import in_networks, parse_networks
        return in_networks(entity, parse_networks(hi.get("networks") or [], "decision.high_impact.networks"))

    def _maybe_upgrade(self, incident_id: str, event: LogEvent, det: Detection) -> None:
        """Un incident ouvert par le ML est confirmé par une signature, ou devient plus grave :
        on met à jour la règle, la sévérité et les variables, et on le trace dans l'audit."""
        inc = self.store.get_incident(incident_id)
        if inc is None:
            return
        new_sev = severity(det.attack_type, det.trigger, det.confidence)
        stronger_source = det.source == "signature" and inc["detector"] != "signature"
        graver = SEVERITY_RANK[new_sev] < SEVERITY_RANK.get(inc["severity"], 9)
        if not (stronger_source or graver):
            return
        sev = new_sev if graver else inc["severity"]
        detector = "signature" if det.source == "signature" else inc["detector"]
        trigger = inc["trigger"] if det.trigger in inc["trigger"].split(" + ") else f"{inc['trigger']} + {det.trigger}"
        confidence = max(inc["confidence"], det.confidence)
        key_vars = {**(inc["key_vars"] or {}), **det.key_vars}
        self.store.update_incident(incident_id, severity=sev, detector=detector, trigger=trigger,
                                   confidence=confidence, key_vars=key_vars)
        self.store.append_audit("detection_update", incident_id, raw_log=event.raw,
                                detection={"detector": det.source, "trigger": det.trigger,
                                           "confidence": det.confidence, "key_vars": det.key_vars,
                                           "severity": sev},
                                comment=f"incident confirmé par {det.trigger} ; sévérité {inc['severity']} -> {sev}")
        self._maybe_switch_playbook({**inc, "severity": sev, "detector": detector, "trigger": trigger,
                                     "confidence": confidence, "key_vars": key_vars}, event)

    def _maybe_switch_playbook(self, inc: dict, event: LogEvent) -> None:
        """La table de décision est réappliquée quand un incident ouvert change (nouvelle règle, gravité).

        Exemple : un incident ouvert par R-BF-01 (alerte + blocage) reçoit ensuite R-BF-02 (succès après
        les échecs) : il passe au playbook PB-BF-COMPROMIS, et seules les étapes manquantes (l'escalade
        vers le responsable SOC) sont exécutées. Rien ne change après une décision humaine."""
        if inc["status"] not in (AUTO_EXECUTED, PENDING) or inc.get("decided_by"):
            return
        pb, rule = self.playbooks.match(inc["attack_type"], inc["trigger"], inc["detector"], inc["severity"],
                                        inc["confidence"], inc["entity_type"],
                                        self._high_impact(inc["entity_type"], inc["entity"]))
        if pb["id"] == inc["playbook"]:
            return
        mode, reason = self.playbooks.decision(pb, rule, risk=round(inc["confidence"] * 100), entity=inc["entity"],
                                               confidence=inc["confidence"], trigger=inc["trigger"],
                                               severity=inc["severity"])
        old = self.playbooks.playbooks.get(inc["playbook"], {"steps": []})
        already = [s for s in old["steps"] if not s["requires_human"]]
        status, action = self.runner.trigger(inc, playbook=pb, skip=already)
        # Montée vers un playbook de confinement automatique (anomalie ML qui dépasse le seuil
        # critique 90 -> PB-WEB-BLOCK) : le blocage devient immédiat, l'incident ne reste pas coincé
        # en attente. On ne garde PENDING que si le nouveau playbook a lui-même une étape à valider
        # (trigger() renvoie alors PENDING).
        taken = f"{inc['action_taken']} ; {action}" if action and action != "aucune action" else inc["action_taken"]
        if status == PENDING:
            mode = "validation humaine"
        self.store.update_incident(inc["incident_id"], playbook=pb["id"], status=status, action_taken=taken,
                                   action_proposed=f"{pb['name']} : {pb['action']}", decision_mode=mode,
                                   decision_reason=reason)
        self.store.append_audit("playbook_update", inc["incident_id"], raw_log=event.raw,
                                action_proposed=f"{pb['name']} : {pb['action']}", action_taken=action,
                                comment=f"playbook {inc['playbook']} -> {pb['id']} (règle {inc['trigger']}, "
                                        f"gravité {inc['severity']})")

    # -------------------------------------------------- supervision humaine
    def human_decision(self, incident_id: str, decision: str, operator: str, comment: str) -> dict:
        """Étapes 3 et 4 du workflow HITL : décision justifiée, horodatée et journalisée."""
        if not operator or not operator.strip():
            raise ValueError("Identifiant de l'analyste obligatoire.")
        if not comment or not comment.strip():
            raise ValueError("Justification obligatoire.")
        incident = self.store.get_incident(incident_id)
        if incident is None:
            raise KeyError(incident_id)
        if incident["status"] != PENDING:
            raise ValueError(f"L'incident {incident_id} n'attend pas de validation (statut {incident['status']}).")
        status, action = self.runner.human_decision(incident, decision, operator.strip())
        self.store.update_incident(incident_id, status=status, action_taken=action, decided_by=operator.strip(),
                                   decided_at=utc_now(), decision=decision, decision_comment=comment.strip())
        if decision == "reject":
            self._record_feedback(incident, "false_positive", operator, comment)
        self.store.append_audit("human_decision", incident_id, action_proposed=incident["action_proposed"],
                                action_taken=action, operator=operator.strip(), decision=decision,
                                comment=comment.strip())
        return self.store.get_incident(incident_id)

    def rollback_action(self, action_id: str, operator: str) -> dict:
        """Annule une action réelle (déblocage d'IP, déverrouillage de compte), tracée dans l'audit."""
        from .response import ResponseExecutor
        return (self.responder or ResponseExecutor(self.cfg, self.store)).rollback(action_id, operator)

    # -------------------------------------------------- boucle d'adaptation
    def label_incident(self, incident_id: str, label: str, analyst: str, comment: str = "") -> None:
        """Vue Adaptation : l'analyste marque un incident comme vrai ou faux positif."""
        if label not in ("false_positive", "true_positive"):
            raise ValueError("label attendu : false_positive ou true_positive")
        incident = self.store.get_incident(incident_id)
        if incident is None:
            raise KeyError(incident_id)
        self.store.update_incident(incident_id, feedback_label=label)
        self._record_feedback(incident, label, analyst, comment)

    def report_missed_attack(self, raw_lines: list[str], analyst: str, comment: str = "") -> int:
        """Faux négatif : l'analyste fournit les journaux d'une attaque non détectée."""
        engine = FeatureEngine(self.features.business_start, self.features.business_end,
                               self.features.internal_networks, self.features.login_paths)
        events = list(parse_lines(raw_lines))
        for e in events:
            f = engine.compute(e)
            self.store.add_feedback(None, "false_negative", e.type, vector(e.type, f), analyst, comment)
        self.store.append_audit("feedback", None, raw_log={"lines": raw_lines[:20]}, operator=analyst,
                                decision="false_negative", comment=comment or f"{len(events)} événement(s)")
        return len(events)

    def _record_feedback(self, incident: dict, label: str, analyst: str, comment: str) -> None:
        vectors = incident.get("feature_vector") or []
        if label == "false_positive":
            for v in vectors:
                self.store.add_feedback(incident["incident_id"], label, incident["ml_source"], v, analyst, comment)
        else:
            self.store.add_feedback(incident["incident_id"], label, incident["ml_source"], None, analyst, comment)
        self.store.append_audit("feedback", incident["incident_id"], operator=analyst, decision=label,
                                comment=comment)

    def retrain(self, analyst: str, validation_events: list[LogEvent] | None = None) -> dict:
        """Réinjecte les retours en attente dans une version candidate du modèle.

        Promotion conditionnelle : la candidate n'est mise en service que si elle fait au moins aussi
        bien que le modèle actuel sur la journée de validation (rappel non dégradé, précision ou F1 au
        moins égal). Sinon, retour à l'ancien modèle ; les deux cas sont tracés dans registry.json et
        dans le journal d'audit. Les retours utilisés sont marqués consommés dans tous les cas."""
        import copy

        from .parser import read_jsonl
        from .pipeline import promote_or_rollback
        if self.detector is None:
            raise RuntimeError("Aucun modèle entraîné : lancez d'abord `python -m cybertron train`.")
        if validation_events is None:
            path = Path(self.cfg["paths"]["data_dir"]) / "validation_day.jsonl"
            if not path.exists():
                raise RuntimeError("Journée de validation absente : lancez `python -m cybertron simulate`.")
            validation_events = read_jsonl(path)
        candidate = copy.deepcopy(self.detector)
        used = 0
        for fb in self.store.pending_feedback():
            if fb["vector"] is None or fb["label"] == "true_positive":
                continue
            candidate.add_feedback(fb["source"], fb["vector"], is_attack=fb["label"] == "false_negative")
            used += 1
        before = self.detector.version
        candidate.retrain()
        result = promote_or_rollback(self.cfg, self.detector, candidate, validation_events, analyst, self.store, used)
        if result["promoted"]:
            self.detector = candidate
        self.store.mark_feedback_used(result["candidate_version"])
        return {"from_version": before, "to_version": result["candidate_version"], "examples_used": used,
                "promoted": result["promoted"], "kept_version": result["kept_version"], "reason": result["reason"]}

    # ------------------------------------------------------------ indicateurs
    def stats(self) -> dict:
        lat = sorted(self.latencies_ms)
        return {
            **self.counters,
            "parsed": self.parse_stats.accepted, "rejected_lines": self.parse_stats.rejected,
            "latency_ms_mean": round(sum(lat) / len(lat), 2) if lat else None,
            "latency_ms_max": round(lat[-1], 2) if lat else None,
        }
