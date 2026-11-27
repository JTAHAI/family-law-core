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
        "89535c7e71b7f4d4e0ed23f48870bd043b1f8c87",
        "e6e4196ef729d21a2cbc627fac846091cde651f9",
        "TAHAIWebServices.MaineFamilyLawLLM",
        "9.0.1.0",
    ),
    "US-NH": Product(
        "50b95093f0b9b63b8bb51cc44eca8a3aeaa4cc01",
        "24bf790364f752ccc7addd0a13424a962ed1a875",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
