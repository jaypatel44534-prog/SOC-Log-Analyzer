# SOC Log Analyzer & Triage Assistant

    A lightweight command-line tool that parses synthetic authentication and web-server events, groups suspicious activity, and produces a prioritized JSON/CSV report.

    ## What this project demonstrates
    - Python log parsing and normalization
- Rule-based detection for repeated failed logins, successful login after failures, and HTTP probing patterns
- Alert severity, evidence, and triage recommendations
- CSV/JSON reporting

    ## Repository structure
    ```text
    01-soc-log-analyzer/
    ├── data/             # Small, synthetic demonstration data
    ├── reports/          # Example findings and evidence
    ├── src/              # Application source code
    ├── tests/            # Basic automated tests
    ├── requirements.txt
    └── README.md
    ```

    ## Requirements
    - Python 3.10 or newer
    - pip

    ## Setup
    ```bash
    python3 -m venv .venv
    source .venv/bin/activate     # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    ```

    ## Run
    ```bash
    python -m src.analyzer --input data/sample_auth.log --output reports/run
    ```

    ## Safety and scope
    This repository is an educational defensive-security project. Use it only on systems,
    files, logs, URLs, and cloud accounts you own or are explicitly authorized to assess.
    The included datasets are synthetic demonstrations, not evidence from a real victim,
    company, malware infection, or cloud tenant.

    ## Reproducibility
    All example results can be reproduced using the included data. Review the source and
    configuration before using the tool in a production environment.

    ## Limitations
    These projects are learning prototypes, not replacements for commercial security
    products, incident-response procedures, or a professional security assessment.

## Run tests
```bash
pytest -q
```

## License
Add a license before publishing if you want to grant reuse permissions. The included code is newly authored for this portfolio pack; verify dependencies and datasets separately.
