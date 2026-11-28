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
        "6db4856caf136bc451d4d778afee4d01234b1b16",
        "e5ec2e6ee0404845d4c2015fd995c3fa7e28c692",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
