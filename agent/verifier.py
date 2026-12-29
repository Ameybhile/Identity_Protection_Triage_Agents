"""Verifier. Checks the model's verdict against facts computed straight from the data.

It is deliberately narrow. It can only make the outcome more cautious (send it to a person);
it can never turn 'needs a human' into 'benign' or 'compromised'.

Two verdicts close an alert: 'benign' and 'attack_blocked'. Both have to be backed by the logs,
because a model that has been misled will pick whichever one is not checked.
"""
from datetime import datetime, timedelta

from . import knowledge as kb
from . import tools

PERSISTENCE = ("User registered security info", "New-InboxRule", "Set-Mailbox", "Consent to application", "Add member to role")
PASSWORD_AT_RISK = ("passwordSpray", "WeakCommonCredential")     # someone else knows the password, or could guess it


def red_flags(alert):
    """Hard facts that say 'this account was probably taken over'."""
    subject = alert["subject"]
    profile = tools.get_user_profile(subject)
    if "error" in profile:
        return []
    flags = []
    if alert.get("risk_event_type") == "leakedCredentials" and profile["password_last_changed"] < alert["time"]:
        flags.append("the leaked password has not been changed since the leak was detected")
    signins = tools.get_signins(subject)["signins"]
    audit = tools.get_audit_events(subject)["events"]
    for s in signins:
        # Only a company location is trusted. The country proves nothing: attackers rent addresses in the victim's own country.
        if s["result"] != "success" or tools.check_named_location(s["ip"])["trusted"]:
            continue
        when = datetime.fromisoformat(s["time"])
        after = [e for e in audit if e["ip"] == s["ip"] and datetime.fromisoformat(e["time"]) >= when and e["operation"] in PERSISTENCE]
        denials = [d for d in signins if d["ip"] == s["ip"] and d["mfa"] == "denied"
                   and timedelta(0) <= when - datetime.fromisoformat(d["time"]) <= timedelta(minutes=30)]
        rep = tools.get_ip_reputation(s["ip"])["category"]
        if after:
            flags.append(f"account change from the same unfamiliar IP after sign-in {s['id']}: {after[0]['operation']}")
        if len(denials) >= 3:
            flags.append(f"{len(denials)} MFA denials in the 30 minutes before successful sign-in {s['id']}")
        if rep in ("anonymising proxy", "hosting provider") and not s["device_id"]:
            flags.append(f"sign-in {s['id']} came from a network classed as '{rep}' with no known device")
    return flags


def _successes(alert):
    """Successful sign-ins from the alert's own address, for this user (or for anyone, if the alert is about the address)."""
    ip = alert.get("ip")
    return [s for s in tools.get_signins_from_ip(ip)["successes"] if alert["subject"] in (ip, s["user"])] if ip else []


def _not_explained(alert):
    """Why 'benign' can't stand. The logs have to explain the alert; the model's word is not enough."""
    subject, profile = alert["subject"], tools.get_user_profile(alert["subject"])
    if "error" in profile:                                       # the alert is about an address, not a user
        return [] if tools.check_named_location(subject)["trusted"] else [f"{subject} is not a company location"]
    reasons = []
    if alert.get("risk_event_type") in PASSWORD_AT_RISK and profile["password_last_changed"] < alert["time"]:
        reasons.append("the password behind this alert has not been changed")
    for s in _successes(alert):
        device = tools.get_device(s["device_id"]) if s["device_id"] else {}
        own_device = device.get("compliant") and device.get("owner") == subject
        if not (tools.check_named_location(s["ip"])["trusted"] or (own_device and s["country"] in profile["usual_countries"])):
            reasons.append(f"sign-in {s['id']} is not from a company location, or from the user's own device in a usual country")
    return reasons


def evidence_items(verdict):
    """The evidence the model listed, ignoring anything that isn't in the agreed format."""
    items = verdict.get("evidence")
    return [e for e in items if isinstance(e, dict)] if isinstance(items, list) else []


def verify(verdict, trace, alert):
    """Return (final_verdict, notes). `verdict` is what the model submitted."""
    if not isinstance(verdict, dict) or verdict.get("verdict") not in tools.VERDICTS:
        return "needs_human", ["the model did not submit one of the allowed verdicts: sent to a person"]
    notes, final = [], verdict["verdict"]
    # Evidence is a lookup that worked. The model's own proposals and failed calls don't count.
    call_ids = {step["id"] for step in trace if step["tool"] in tools.READ_TOOLS and "error" not in step["result"]}
    evidence = evidence_items(verdict)
    ungrounded = [e for e in evidence if e.get("source") not in call_ids]
    if ungrounded:
        notes.append(f"{len(ungrounded)} evidence item(s) cite a lookup that was never made or didn't work")
    if final != "needs_human" and (ungrounded or len({e.get("source") for e in evidence}) < 2):
        notes.append("verdict is not backed by at least two different lookups: sent to a person")
        final = "needs_human"

    profile = tools.get_user_profile(alert["subject"])
    if profile.get("break_glass") and final != "needs_human":
        notes.append("break-glass account: always reviewed by a person")
        final = "needs_human"

    flags = red_flags(alert)
    if alert.get("risk_state") == "confirmedCompromised":
        flags.append("an administrator has confirmed this user compromised")
    against = {"benign": flags + _not_explained(alert),
               "attack_blocked": flags + [f"sign-in {s['id']} from this address succeeded" for s in _successes(alert)]}.get(final, [])
    if against:
        notes.append(f"closing as {final} contradicts the data: " + "; ".join(against))
        final = "needs_human"
    if final == "compromised" and not flags:
        notes.append("'compromised' is not supported by the data: sent to a person")
        final = "needs_human"
    return final, notes


def pretriage(alert):
    """Decide, before any model is called, whether an alert that ID Protection already closed can stay closed.

    Returns (close: bool, reason: str). Closing is refused when the data contradicts the closed state.
    """
    state, detail = alert.get("risk_state"), alert.get("risk_detail", "none")
    if alert.get("source") != "ID Protection" or state not in kb.CLOSED_STATES:
        return False, ""
    why = kb.RISK_DETAIL.get(detail, detail)
    flags = red_flags(alert)
    if flags:
        return False, f"ID Protection shows this as {state} ({why}), but the data disagrees: " + "; ".join(flags)
    det = kb.DETECTIONS.get(alert.get("risk_event_type"), kb.DETECTIONS["generic"])
    if detail == "userPassedMFADrivenByRiskBasedPolicy" and not det["mfa_clears"]:
        return False, f"closed because the user passed MFA, but passing MFA does not clear '{det['name']}'"
    return True, f"Already {kb.CLOSED_STATES[state]} in ID Protection ({why}), and nothing in the logs contradicts it"
