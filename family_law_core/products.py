"""Immutable source identities for the two existing state applications."""

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True, slots=True)
class Product:
    commit: str
    tree: str
    package_identity: str
    package_version: str


PRODUCTS = MappingProxyType({
    "US-ME": Product(
        "dabc1655aaea1a8b2cf80d8a2f118fc8388f956c",
        "2e20284709b14019f75f6b8d35462e76f255bbbd",
        "TAHAIWebServices.MaineFamilyLawLLM",
        "9.0.3.0",
    ),
    "US-NH": Product(
        "6060d4730b76f06354d943bdd21d7be8167a9d9d",
        "bae9380f01ea8da249b76b7de6f641f0e091ff04",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
