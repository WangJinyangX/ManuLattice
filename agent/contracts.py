from datetime import date
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_BYTES = 24 * 1024
MODEL_TIMEOUT = 15

class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Evidence(Contract):
    sourceId: str = Field(min_length=1, max_length=160)
    version: str = Field(min_length=1, max_length=160)
    excerpt: str = Field(max_length=1600)


class Fact(Contract):
    id: str = Field(min_length=1, max_length=160)
    text: str = Field(min_length=1, max_length=1200)
    sourceIds: list[str] = Field(min_length=1, max_length=30)


class Input(Contract):
    scenario: Literal["QUALITY", "DELIVERY"]
    truncated: bool
    evidence: list[Evidence] = Field(max_length=30)
    facts: list[Fact] = Field(max_length=30)


class Observation(Contract):
    text: str = Field(min_length=1, max_length=320)
    referenceIds: list[str] = Field(min_length=1, max_length=3)


class Guidance(Contract):
    questions: list[Observation] = Field(max_length=2)
    suggestions: list[Observation] = Field(max_length=2)


class Tariff(Contract):
    model: str = Field(min_length=1, max_length=200)
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    source: str = Field(min_length=1, max_length=300)
    asOf: date
    input: Decimal = Field(ge=0, max_digits=12, decimal_places=6)
    cachedInput: Decimal = Field(ge=0, max_digits=12, decimal_places=6)
    output: Decimal = Field(ge=0, max_digits=12, decimal_places=6)

    @model_validator(mode="after")
    def check_cache_rate(self):
        if self.cachedInput > self.input:
            raise ValueError("cachedInput rate must not exceed input rate")
        return self
