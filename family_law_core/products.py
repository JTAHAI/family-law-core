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
        "95eb774e67c2d933549b604d3ba447535c66eedb",
        "c2856a17bcf2dd935b4baec68689153e1859ceea",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
