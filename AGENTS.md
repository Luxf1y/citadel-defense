# Agent / maintainer notes

- Project: Citadel Security Operations — Python 3.9+, standard-library web console + cryptography, tests via `./scripts/test.sh`.
- Publish target: `origin` → `https://github.com/Luxf1y/citadel-defense` (`main`).
- First commit the reviewed feature change(s) on `main`. Then **every version
  update must be released and pushed once** with:

  ```bash
  ./scripts/release.sh patch "short summary"
  # or minor / major / an explicit X.Y.Z
  ```

  The script bumps both version files, runs the 70-test suite, commits, creates
  annotated tag `vX.Y.Z`, and atomically pushes `main` plus the tag.
- Never commit `.citadel-data/`, `.venv/`, `.cache/`, `.env*`, browser state or
  real credentials. `feeds/demo_private.pem` is a deliberately public demo key
  and must never be used in production.
- Keep the safety boundary in README: no outbound retaliation. Active defense
  means local, reversible bans, deception, tarpits, alerts and evidence.
