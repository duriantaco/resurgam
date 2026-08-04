"""Canonical technology anchors shared by independent evidence surfaces."""

from __future__ import annotations

from resurgam.intelligence.model import Entity


_CANONICAL_LABELS = {
    "angular": "Angular",
    "django": "Django",
    "electron": "Electron",
    "esbuild": "esbuild",
    "expo": "Expo",
    "express": "Express",
    "fastapi": "FastAPI",
    "fastify": "Fastify",
    "flask": "Flask",
    "hatchling": "Hatchling",
    "jest": "Jest",
    "koa": "Koa",
    "maturin": "Maturin",
    "nestjs": "NestJS",
    "next.js": "Next.js",
    "nuxt": "Nuxt",
    "numpy": "NumPy",
    "pandas": "pandas",
    "pnpm": "pnpm",
    "poetry": "Poetry",
    "pytorch": "PyTorch",
    "react": "React",
    "react native": "React Native",
    "setuptools": "setuptools",
    "sqlalchemy": "SQLAlchemy",
    "starlette": "Starlette",
    "svelte": "Svelte",
    "sveltekit": "SvelteKit",
    "typescript": "TypeScript",
    "vercel": "Vercel",
    "vite": "Vite",
    "vitest": "Vitest",
    "vue": "Vue",
    "webpack": "webpack",
    "wordpress": "WordPress",
}
_ALIASES = {
    "nextjs": "next.js",
}


def canonical_technology_entity(name: str) -> Entity:
    if not isinstance(name, str) or not name.strip():
        raise ValueError("technology name must be non-empty text")
    if "\x00" in name or len(name.encode("utf-8")) > 512:
        raise ValueError("technology name is invalid or exceeds the text limit")
    key = " ".join(name.split()).casefold()
    key = _ALIASES.get(key, key)
    return Entity(
        kind="technology",
        key=key,
        label=_CANONICAL_LABELS.get(key, key),
        properties={},
    )


__all__ = ["canonical_technology_entity"]
