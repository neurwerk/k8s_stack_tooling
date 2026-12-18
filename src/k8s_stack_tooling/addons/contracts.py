"""Strict names and field references shared by setup and identity declarations."""

import re
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,62}$")]
FieldName = Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,63}$")]


def _instance_name(value: str) -> str:
    if value.count("{instance}") > 1 or not re.fullmatch(
        r"[a-z][a-z0-9-]{0,62}", value.replace("{instance}", "x")
    ):
        raise ValueError("expected a literal name or one instance marker")
    return value


InstanceName = Annotated[str, AfterValidator(_instance_name)]


class ContractError(ValueError):
    """Invalid nonsecret authority; messages never include supplied values."""


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class FieldRef(Contract):
    record: Name
    field: FieldName
