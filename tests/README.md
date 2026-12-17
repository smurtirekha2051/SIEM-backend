# Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/test_unit.py tests/test_gemini.py        # no services needed
```

End-to-end tests need PostgreSQL and a running API (they skip themselves if the API is unreachable):

```bash
export DATABASE_URL=postgresql://soc:pass@localhost:5432/soc JWT_SECRET=<32+ chars>
export ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD='<strong password>'
python -m app.migrate && python -m app.seed
python -m app &                                   # API on :4000 (SOC_API_URL to change)
python -m pytest tests/test_e2e.py
```

Run them against a **freshly started** API: the login rate limit (20 per 15 min per IP) is in memory and the suite
logs in a number of times. Tests create uniquely named users/sources/indicators and are safe to repeat, but use a
development database, not production.
