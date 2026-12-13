# Gate rule: a policy assignment carrying remediation effects without an identity
# applies cleanly and then silently never remediates. Make that mistake unmergeable.
package main

import rego.v1

assignment_types := {
	"azurerm_management_group_policy_assignment",
	"azurerm_subscription_policy_assignment",
	"azurerm_resource_group_policy_assignment",
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type in assignment_types
	rc.change.actions[_] != "delete"
	# `terraform show -json` renders a missing identity block as [], which Rego treats
	# as present; `not after.identity` let it through. Count the blocks instead.
	count(object.get(rc.change.after, "identity", [])) == 0
	msg := sprintf("%s: policy assignments must carry an identity block (remediation effects silently no-op without one)", [rc.address])
}
