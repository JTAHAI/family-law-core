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
        "3ed38b5fc4301bd1befc215c584f57ae10d611af",
        "8852a9092ebddd1ebe43c5a0f8461065fb47b3f7",
        "TAHAIWebServices.MaineFamilyLawLLM",
        "9.0.3.0",
    ),
    "US-NH": Product(
        "b4f50b7efaa10c9b212993910b9040f539c33e6a",
        "0d1cb52cb01ffd105dd68aaa46a3017c0ffcabe3",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
