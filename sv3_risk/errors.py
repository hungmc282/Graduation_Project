"""SV3 risk errors aligned with `common.errors` (ARCHITECTURE.md, mục 8)."""

from common.errors import ContractError, UnsupportedVersionError


class RiskContractError(ContractError, ValueError):
    """Invalid input or inconsistent upstream graph result (HTTP 422)."""


class UnsupportedRiskModelError(UnsupportedVersionError, RiskContractError):
    """Requested risk model, metric, or parameters are unsupported (HTTP 409)."""


class IncompletePathSearchError(RiskContractError):
    """Exact ranking cannot be computed from an incomplete path search (HTTP 422)."""

    code = "INCOMPLETE_PATH_SEARCH"
