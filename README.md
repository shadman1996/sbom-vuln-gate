# sbom-vuln-gate

![CI](https://github.com/shadman1996/sbom-vuln-gate/actions/workflows/ci.yml/badge.svg)

Zero-dependency **software supply-chain security** CLI that parses `requirements.txt` and `package-lock.json`, emits a **CycloneDX 1.5 JSON SBOM**, flags **unpinned dependencies**, detects **typosquatting lookalikes**, and enforces **CI policy gates**.

## Quickstart

```bash
python sbom_vuln_gate.py samples/requirements.txt --sbom-out sbom.cdx.json --fail-on HIGH
```

## Run Tests

```bash
python -m unittest discover -v
```

## License

MIT
