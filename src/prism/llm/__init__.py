"""Everything around a model call except the call itself: consent, spending, answer handling.

There is no provider client in PRISM. Adding one needs decision O3 (the provider's data terms)
and is the only missing piece: it implements ``prism.llm.verifier.ModelClient``.
"""
