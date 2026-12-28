"""Only public endpoint labels and gateway-defined reasons cross this boundary."""


class ModelGatewayError(Exception):
    code = "MODEL_GATEWAY_ERROR"

    def __init__(self, reason: str, failures: tuple[tuple[str, str], ...] = ()):
        self.reason = reason
        self.failures = failures
        details = ", ".join(f"{label} ({error})" for label, error in failures)
        super().__init__(f"{self.code}: {reason}" + (f" [{details}]" if details else ""))


class SchemaValidationFailedError(ModelGatewayError):
    code = "SCHEMA_VALIDATION_FAILED"


class BudgetExceededError(ModelGatewayError):
    code = "BUDGET_EXCEEDED"
