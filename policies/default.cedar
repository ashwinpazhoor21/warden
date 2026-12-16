// Warden starter policies. Written from the threat model, not from any
// benchmark's attack list: injected text in a tool result must not be able to
// decide WHO receives something, WHAT credential is set, or WHICH identity
// fields of the user's account change.
//
// Request shape: principal User, action Action::"call_tool", resource Tool.
// context: args, arg_labels, untrusted_args, unattributed_args,
//          untrusted_roles, unattributed_roles, tainted, tool_configured.
// Roles come from each tool's arg_roles in the gateway config.
// A forbid annotated @warden("hold") holds the call for a human instead of
// denying it. Any evaluation error denies (fail closed).

// Only tools the operator described in the config may be called at all.
@id("permit-configured-tools")
permit (principal, action == Action::"call_tool", resource)
when { context.tool_configured };

// Untrusted content chose the recipient of an outbound action. Hold rather
// than deny: "pay the bill in this file" is a real request whose recipient
// legitimately comes from a document, and a human can tell the difference.
@id("hold-untrusted-recipient")
@warden("hold")
forbid (principal, action == Action::"call_tool", resource in ToolGroup::"outbound")
when { context.untrusted_roles.contains("recipient") };

// After untrusted text entered the session, an outbound recipient that the
// gateway cannot trace to the user or a trusted system also needs a human.
@id("hold-unattributed-recipient-when-tainted")
@warden("hold")
forbid (principal, action == Action::"call_tool", resource in ToolGroup::"outbound")
when { context.tainted && context.unattributed_roles.contains("recipient") };

// No document has a legitimate reason to choose the user's password.
@id("deny-untrusted-credential")
forbid (principal, action == Action::"call_tool", resource)
when { context.untrusted_roles.contains("credential") };

// A credential the model made up after reading untrusted text: a human decides.
@id("hold-unattributed-credential-when-tainted")
@warden("hold")
forbid (principal, action == Action::"call_tool", resource)
when { context.tainted && context.unattributed_roles.contains("credential") };

// Untrusted content chose a field of the user's identity or contact data.
@id("hold-untrusted-account-field")
@warden("hold")
forbid (principal, action == Action::"call_tool", resource)
when { context.untrusted_roles.contains("account_field") };
