<div align="center">
  <img src="./assets/banner.svg" alt="NetSec & VPN Diagnostics Kit Banner" width="100%" />
</div>

<br/>

<div align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/CCNP-Cisco_Certified-1BA0D7?style=for-the-badge&logo=cisco&logoColor=white" />
  <img src="https://img.shields.io/badge/Ops-VPN_%26_VoIP_RCA-10B981?style=for-the-badge" />
</div>

---

## Overview

**`netsec-vpn-diagnostics-kit`** automates enterprise VPN tunnel triage (IKE Phase 1 / IPsec Phase 2), VoIP jitter/latency QoS diagnostics, certificate expiry alerts, and Mean Time to Resolution (**MTTR**) SLA reporting—grounded in **CCNP** network engineering and enterprise escalation management at **HCLTech** and **Accenture**.

### Quick Start

```bash
PYTHONPATH=src python -m netsec_kit.cli --input data/sample_telemetry.json
python -m unittest discover -s tests -v
```

---

Built by **[Mohammed Arbaz Ulla](https://github.com/MohammedA18)** • CCNP Network & Cybersecurity Specialist
