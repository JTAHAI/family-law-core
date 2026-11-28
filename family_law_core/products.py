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
        "2648e4a918d1fee86464b5b879a329ed8a28b229",
        "23ddc8edad9010e998e171ba8b591ff974bc7bb3",
        "TAHAIWebServices.MaineFamilyLawLLM",
        "9.0.3.0",
    ),
    "US-NH": Product(
        "f60eb88fe9930cc40dbef51aa1be01a1d65902b0",
        "3e625b1fab2e121d662793a24b8963b718735ac8",
        "TAHAIWebServices.NewHampshireFamilyLawLLM",
        "8.0.10.0",
    ),
})
