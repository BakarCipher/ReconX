from ipaddress import IPv4Network

from .db import SecurityPolicy
from .policy import configured_scopes


def settings(db):
    return db.get(SecurityPolicy, 1) or SecurityPolicy(
        id=1, registration_enabled=True, scanning_enabled=True, scans_per_minute=4, approved_scopes=None
    )


def effective_scopes(policy):
    ceiling = configured_scopes()
    if policy.approved_scopes is None:
        return ceiling
    networks = [IPv4Network(value) for value in policy.approved_scopes]
    return sorted({narrower for approved in networks for allowed in ceiling if approved.overlaps(allowed)
                   for narrower in [approved if approved.subnet_of(allowed) else allowed]})

