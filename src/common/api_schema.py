"""Explicit HTTP schemas for manually parsed bodies and shared API errors."""

from http import HTTPStatus

from .errors import STATUS_CODES

CID_SCHEMA = {"type": "string", "pattern": "^[0-9a-f]{64}$", "minLength": 64, "maxLength": 64}
BINARY_SCHEMA = {"type": "string", "format": "binary"}
CID_RESULT_SCHEMA = {
    "type": "object", "required": ["cid"], "additionalProperties": False,
    "properties": {"cid": CID_SCHEMA},
}
ERROR_SCHEMA = {
    "type": "object", "required": ["error"], "additionalProperties": False,
    "properties": {"error": {
        "type": "object", "required": ["code", "message"], "additionalProperties": False,
        "properties": {
            "code": {"type": "string", "enum": sorted(set(STATUS_CODES.values()) | {"corrupt_data"})},
            "message": {"type": "string"},
        },
    }},
}
ERROR_RESPONSES = {
    status: {
        "description": HTTPStatus(status).phrase,
        "content": {"application/json": {"schema": ERROR_SCHEMA}},
        **({"headers": {"Allow": {"schema": {"type": "string"}}}} if status == 405 else {}),
        **({"headers": {"Retry-After": {"schema": {"type": "string"}, "example": "1"}}}
           if status == 503 else {}),
    }
    for status in STATUS_CODES if status != 400
}


def body_schema(media_type: str, schema: dict) -> dict:
    """Document a body without enabling eager framework parsing/validation."""
    return {"requestBody": {"required": True, "content": {media_type: {"schema": schema}}}}


def success_schema(media_type: str, schema: dict) -> dict:
    return {200: {"description": "Successful Response", "content": {media_type: {"schema": schema}}}}
