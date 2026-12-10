"""PRISM's review engine: framework-independent, deterministic pipeline stages.

Nothing in this package imports FastAPI, Streamlit, SQLAlchemy or an LLM client. The API and
worker persist and serve its results; the public demo runs it in-process with the scanner
step replayed from a recorded run.
"""
