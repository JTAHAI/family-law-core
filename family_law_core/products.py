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
        "d5f96cdf07ed0ac8f7f4574e719944a689247dd4",
        "8cb453eaaee80b73352622bdd23b0b510158aed6",
        "TAHAIWebServices.MaineFamilyLawLLM",
        "9.0.3.0",
    ),
    "US-NH": Product(
        "3f5bda944a1d9571149a6c02ac79146823a6a072",
        "2cb70f0fc6594c87c6101f32644b171d07888d8f",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
