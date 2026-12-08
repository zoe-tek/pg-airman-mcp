# PG Airman MCP 1.1.2rc1

The candidate is a PostgreSQL client. Operator compatibility here covers a client connecting to an operator-managed database Service with the application Secret and the operator-issued CA. It does not grant the MCP server Kubernetes API permissions.

## Compatibility evidence, 2026-12-08

| Environment | Database releases exercised | Result |
| --- | --- | --- |
| PostgreSQL official container, ordinary login role | 15.20, 16.16, 17.12, 18.7, 19.0 | MCP initialization, tool discovery, version query and schema discovery passed |
| CloudNativePG 1.30.2 on Kubernetes 1.35.0 | 15.20, 16.16, 17.12, 18.7 | Same MCP checks passed over verified TLS with the operator-provided application URI and CA, arbitrary non-root UID, read-only root filesystem and no service-account token |
| EDB Postgres AI for CloudNativePG Cluster 1.30.2 | Pending | EDB operator registry requires authenticated access |
| PostgreSQL 19 on CloudNativePG | Pending stable operator support | 1.31.0 RC2 was the available preview on the test date |

Run the protocol test in a candidate container by mounting `tests/release/operator_smoke.py` read-only, sourcing `AIRMAN_MCP_DATABASE_URL` from the application Secret, and setting `PG_MINOR` to the expected version. For managed clusters set `PGSSLMODE=verify-full` and point `PGSSLROOTCERT` to the mounted CA. Invoke `/app/.venv/bin/python /test/operator_smoke.py`. Keep connection credentials out of shell logs. Repeat in the EDB test namespace for every EDB database release and edition that will be advertised. These checks exercise the client protocol and metadata path. The Docker-backed pytest suite exercises the analysis tools and extensions.

[PostgreSQL release policy](https://www.postgresql.org/support/versioning/) · [CloudNativePG releases](https://cloudnative-pg.io/releases/) · [EDB operator release notes](https://www.enterprisedb.com/docs/postgres_for_kubernetes/latest/rel_notes/1_30_2_rel_notes/)

## RHACS review

The linux/amd64 image uses Red Hat UBI 10 and installs runtime RPMs from UBI repositories. Preserve the RPM database for Scanner V4. The local Trivy 0.77.0 preflight used the 2026-12-07 vulnerability database and scanned both OS and Python packages. Its result is specific to the image and advisory snapshot. The work-side approval requires the same image in a registry accessible to Central.

With the organization's authenticated roxctl environment and the candidate reference in `IMAGE` (including its registry manifest digest), retain both outputs and the policy check exit status. Rebuilding or promoting a different image requires a new scan.

```sh
roxctl image scan --force --image "$IMAGE" --output json > rhacs-scan.json
roxctl image check --image "$IMAGE" --output json > rhacs-policy.json
```

Record the registry digest, Central/Scanner version, scan date, any policy violations and the team's disposition alongside the SBOM. Review restricted-mode SQL hardening tasks in fork issue #1 separately from dependency CVEs.

[Red Hat image scan and policy checks](https://docs.redhat.com/en/documentation/red_hat_advanced_cluster_security_for_kubernetes/4.3/html/roxctl_cli/checking-policy-compliance-1)
