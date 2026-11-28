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
        "7fc24f7d30cae95423c638c901299f2630fc3718",
        "31d00e7859a01a7e546b0dcfdc74244e0b97791d",
        "TAHAIWebServices.MaineFamilyLawLLM",
        "9.0.3.0",
    ),
    "US-NH": Product(
        "431ddfff52a1734e850ab17c0c0d443f530f70f6",
        "8c3712f36be7b7c6cd68f2da5ac4ac0bce24b0af",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
