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
        "f9b2db9ab19b854776401a14693b47b076b20e7f",
        "810c6327e7b307f0d8b58ae46f2736d365fc055f",
        "TAHAIWebServices.MaineFamilyLawLLM",
        "9.0.3.0",
    ),
    "US-NH": Product(
        "cb75c01a7b732e46e3c0678685dc01a993cdb93e",
        "eafde107056df323cc9326b957bc637aa922c357",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
