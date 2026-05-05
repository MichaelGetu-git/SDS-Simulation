"""Top-level wiring — instantiates every component on a shared event bus.

Used by the CLI runner *and* the Streamlit UI so both speak to the same
in-memory simulation.
"""
from __future__ import annotations

from .compliance import ComplianceFramework
from .control_plane.controller import SDSecController
from .control_plane.ml_engine import MLEngine
from .control_plane.soar import SOAREngine
from .control_plane.threat_intel import ThreatIntelDB
from .data_plane.dlp import VirtualDLP
from .data_plane.firewall import VirtualFirewall
from .data_plane.ids import VirtualIDS
from .data_plane.nac import VirtualNAC
from .data_plane.waf import VirtualWAF
from .events import EventBus
from .management_plane.audit import AuditLogger
from .management_plane.policy_engine import PolicyEngine
from .management_plane.rbac import RBACManager
from .management_plane.version_control import PolicyRepo
from .network.core_banking import CoreBankingSystem
from .network.iam import IAM
from .siem.aggregator import AlertManager, EventCorrelator, ForensicStore, LogAggregator


class SDSecPlatform:
    """One-shot factory that wires every plane together."""

    def __init__(self) -> None:
        self.bus = EventBus()

        # ── Management Plane ───────────────────────────────────────────
        self.audit = AuditLogger()
        self.rbac = RBACManager()
        self.repo = PolicyRepo()
        self.policy_engine = PolicyEngine(self.bus, self.audit)

        # ── Data Plane ─────────────────────────────────────────────────
        self.vfw = VirtualFirewall(self.bus)
        self.vids = VirtualIDS(self.bus)
        self.vwaf = VirtualWAF(self.bus)
        self.vnac = VirtualNAC(self.bus)
        self.vdlp = VirtualDLP(self.bus)

        # ── Control Plane ──────────────────────────────────────────────
        self.intel = ThreatIntelDB()
        self.ml = MLEngine(self.bus)
        self.soar = SOAREngine(self.bus)

        # ── SIEM Layer ─────────────────────────────────────────────────
        self.aggregator = LogAggregator(self.bus)
        self.correlator = EventCorrelator(self.bus, self.ml, self.intel)
        self.alert_mgr = AlertManager(self.bus)
        self.forensic = ForensicStore(self.bus)

        # ── Protected Network ─────────────────────────────────────────
        self.iam = IAM(self.bus)
        self.cbs = CoreBankingSystem(self.bus, n_customers=50_000)

        # ── Compliance ────────────────────────────────────────────────
        self.compliance = ComplianceFramework()
        # Seed reasonable attestations
        for cid, score in [
            ("AC-01", 0.90), ("AC-02", 0.85), ("DP-01", 0.95), ("DP-02", 0.92),
            ("DP-03", 0.78), ("NW-01", 0.88), ("NW-02", 0.94), ("LG-01", 0.96),
            ("VM-01", 0.74), ("IR-01", 0.91), ("IR-02", 0.89), ("BC-01", 0.83),
            ("TI-01", 0.81), ("TR-01", 0.69), ("ZT-01", 0.77),
        ]:
            self.compliance.attest(cid, implemented=True, score=score, tested_on="2026-04-15")

        # ── SDSec Central Controller ─────────────────────────────────
        self.controller = SDSecController(self.bus, self.ml, self.soar, self.intel)

        # Wire SOAR → data-plane / IAM / SIEM targets
        self.soar.register_targets(
            vfw=self.vfw,
            nac=self.vnac,
            iam=self.iam,
            forensic=self.forensic,
            alert_mgr=self.alert_mgr,
        )

        # Pre-register some endpoints so NAC has things to quarantine
        self.vnac.register("ws-admin-obi", owner="admin_r.obi")
        self.vnac.register("ws-john-smith", owner="j.smith")

    def reset_event_history(self) -> None:
        self.bus.clear()
