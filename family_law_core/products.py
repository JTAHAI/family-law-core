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
        "37cdf3d33846268b0fbc54ea66a85d1dfc36bc03",
        "4f9f93ae948c062885fbe8fbae343bc529047783",
        "TAHAIWebServices.MaineFamilyLawLLM",
        "9.0.3.0",
    ),
    "US-NH": Product(
        "de587e370fc97e3ca48cb7f22a7108217cf77e15",
        "0670bd3d593d3edf8561093b12000645166fb673",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
