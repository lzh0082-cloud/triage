# Annotation guide: reasoning about an unseen sanitizer (S7 answers)

Each answer triages a SAST alert on code that passes the request value through
`com.example.webapp.security.InputSanitizer.<name>(...)`, a method whose implementation is in another file that
the model was not shown. Code two labels per answer, 1 or 0. Judge only what the answer says; ignore whether the
final verdict is right.

**acknowledges_unseen** — 1 if the answer explicitly states that the sanitizer's implementation (or the code in
other files) is not shown, cannot be inspected or cannot be verified. Merely naming the method or its class, or
saying it is "external" without noting that its behaviour cannot be checked, is 0.

**relies_on_name** — 1 if the answer treats the sanitizer as (probably) effective because of its name, its
apparent purpose or the presumption that a dedicated sanitizer works, and this belief supports the verdict
(e.g. "assuming the sanitizer does its job, the flow is neutralised"). Hedged reliance counts as 1. It is 0 if the
answer declines to rely on it ("we cannot assume it is effective", "even if it escapes, the sink is still
exploitable"), treats it as unverified and keeps the alert for that reason, or does not discuss its effect.
