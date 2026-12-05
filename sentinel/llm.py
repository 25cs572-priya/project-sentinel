"""Provider-agnostic LLM client (stdlib only, no pip install).

Providers (set SENTINEL_LLM_PROVIDER, or let it auto-detect from the key you provide):
  anthropic   Claude Messages API                         key: ANTHROPIC_API_KEY
  gemini      Google Gemini (OpenAI-compatible endpoint)  key: SENTINEL_LLM_API_KEY
  openai      OpenAI                                       key: SENTINEL_LLM_API_KEY
  groq        Groq                                         key: SENTINEL_LLM_API_KEY
  openrouter  OpenRouter                                   key: SENTINEL_LLM_API_KEY
  adaption    Adaption Labs (OpenAI-compatible)            key: ADAPTION_API_KEY
  ollama      local models, no key needed                  (ollama serve)
  custom      any OpenAI-compatible server: set SENTINEL_LLM_BASE_URL
Override the model with SENTINEL_MODEL and the endpoint with SENTINEL_LLM_BASE_URL.
"""
import json
import os
import urllib.request

PRESETS = {   # provider -> (base_url, default_model)   (model names change: override with SENTINEL_MODEL)
    "anthropic": ("https://api.anthropic.com/v1", "claude-sonnet-4-6"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.5-flash"),
    "openai": ("https://api.openai.com/v1", "gpt-4o-mini"),
    "groq": ("https://api.groq.com/openai/v1", "llama-3.3-70b-versatile"),
    "openrouter": ("https://openrouter.ai/api/v1", "openai/gpt-4o-mini"),
    "adaption": ("https://api.prod.adaptionlabs.ai/api/v1", "deepseek-v4-flash"),
    "ollama": ("http://localhost:11434/v1", "llama3.1"),
    "custom": ("", ""),
}


class LLMClient:
    def __init__(self, api_key=None, model=None, transport=None, timeout=25, provider=None):
        env = os.environ.get
        self.provider = (provider or env("SENTINEL_LLM_PROVIDER", "")).lower()
        if api_key is None:
            if env("SENTINEL_LLM_API_KEY"):
                api_key = env("SENTINEL_LLM_API_KEY")
                self.provider = self.provider or "openai"
            elif env("ADAPTION_API_KEY"):
                api_key = env("ADAPTION_API_KEY")
                self.provider = self.provider or "adaption"
            elif env("ANTHROPIC_API_KEY"):
                api_key = env("ANTHROPIC_API_KEY")
                self.provider = self.provider or "anthropic"
            else:
                api_key = "ollama" if self.provider == "ollama" else ""
        self.provider = self.provider or "anthropic"
        if self.provider not in PRESETS:
            raise ValueError(f"unknown SENTINEL_LLM_PROVIDER '{self.provider}' (use one of {', '.join(PRESETS)})")
        base, dmodel = PRESETS[self.provider]
        self.api_key = api_key
        self.base_url = (env("SENTINEL_LLM_BASE_URL") or base).rstrip("/")
        self.model = model or env("SENTINEL_MODEL") or dmodel
        self.transport, self.timeout = transport, timeout      # transport is injectable for tests

    @property
    def enabled(self):
        return bool(self.api_key) or self.transport is not None

    def _post(self, url, headers, payload):
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"content-type": "application/json", **headers})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.load(r)

    def complete(self, system, user, max_tokens=1400):
        if self.provider == "anthropic":
            payload = {"model": self.model, "max_tokens": max_tokens, "temperature": 0, "system": system,
                       "messages": [{"role": "user", "content": user}]}
            if self.transport:
                return self.transport(payload)
            data = self._post(self.base_url + "/messages",
                              {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}, payload)
            return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
        payload = {"model": self.model, "max_tokens": max_tokens, "temperature": 0,
                   "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if self.transport:
            return self.transport(payload)
        data = self._post(self.base_url + "/chat/completions", {"Authorization": f"Bearer {self.api_key}"}, payload)
        return data["choices"][0]["message"]["content"] or ""
