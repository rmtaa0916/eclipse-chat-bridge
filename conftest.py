"""Standalone offline test bootstrap; production imports are unchanged."""
import importlib.util
import sys
import types

if importlib.util.find_spec("chat_docs_core") is None:
    core = types.ModuleType("chat_docs_core")
    class GoogleDocsClient:
        def __init__(self, *args, **kwargs):
            raise RuntimeError("Standalone tests must mock the Google Docs client")
    core.GoogleDocsClient = GoogleDocsClient
    sys.modules["chat_docs_core"] = core
