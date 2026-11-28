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
        "8bafd2d314f8de41e7022bee7974d2a09807f43a",
        "6b73dd41c40dc059197ee7b6331475a1024b3843",
        "TAHAIWebServices.MaineFamilyLawLLM",
        "9.0.3.0",
    ),
    "US-NH": Product(
        "e1d267834ac1da9f595e4121aec1fc49789026e5",
        "36532f73d00974eff4e4fbb2e2c51218e5fcf6e4",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
