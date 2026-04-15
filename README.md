# OCI EU Compliance Scanner

Reusable OCI readiness scanner for EU-focused regulatory and governance conversations.

Primary frameworks:
- GDPR
- NIS
- NIS2
- DORA
- EU AI Act

Supporting frameworks included in the mapping payload:
- ISO/IEC 27001
- ISO 22301
- ISO/IEC 27701
- ISO/IEC 42001
- EU Cybersecurity Act / EUCC
- EU Cyber Resilience Act
- NIST CSF 2.0
- NIST Privacy Framework
- NIST AI RMF 1.0
- CIS Controls v8
- CIS Benchmarks

## What It Does

The scanner inspects an OCI tenancy and scores a control-ready capability baseline across:
- sovereignty and residency choices
- access governance
- data protection and privacy controls
- security operations and observability
- resilience and exposure reduction
- AI governance overlays

This is a readiness and control-mapping scanner, not a legal determination engine.

## Usage

```bash
python scanner.py --profile DEFAULT --tenancy <TENANCY_OCID> --region eu-frankfurt-1
python server.py --profile DEFAULT --tenancy <TENANCY_OCID> --region eu-frankfurt-1 --scan-on-start
```

API endpoints:
- `GET /health`
- `GET /api/eu/summary`
- `GET /api/eu/frameworks`
- `GET /api/eu/nis-delta`
- `GET /api/eu/history`
- `GET /api/eu/scan/status`
- `GET /api/eu/report`
- `POST /api/eu/scan`

## OCI-DEMO Integration

OCI-DEMO can proxy this scanner through `control_plane/api/routers/compliance.py` using:

```bash
export OCI_EU_COMPLIANCE_SCANNER_URL=http://127.0.0.1:8081
```

## Deployment Layout

The repo mirrors the existing scanner pattern used in OCI-DEMO:

```text
oci-eu-compliance-scanner/
├── scanner.py
├── server.py
├── config/
│   ├── framework_catalog.json
│   └── oci_capability_map.json
├── deploy/
│   ├── build_stack.sh
│   ├── eu-compliance-scanner.service
│   ├── provision_vm.sh
│   ├── setup.sh
│   └── terraform/
│       ├── main.tf
│       ├── schema.yaml
│       └── cloud-init.sh
└── tests/
    └── test_scanner.py
```
