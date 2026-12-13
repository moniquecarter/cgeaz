package main

import rego.v1

# Fixtures shaped like `terraform show -json` output: a missing identity block is
# an empty list, not an absent key.
assignment(identity) := {"resource_changes": [{
	"address": "azurerm_management_group_policy_assignment.fix_public_blob",
	"type": "azurerm_management_group_policy_assignment",
	"name": "fix_public_blob",
	"change": {"actions": ["create"], "after": {"identity": identity}},
}]}

test_assignment_with_identity_passes if {
	count(deny) == 0 with input as assignment([{"type": "UserAssigned", "identity_ids": ["uami"]}])
}

test_assignment_with_empty_identity_fails if {
	some msg in deny with input as assignment([])
	contains(msg, "must carry an identity block")
}

test_assignment_without_identity_key_fails if {
	some msg in deny with input as {"resource_changes": [{
		"address": "azurerm_subscription_policy_assignment.x",
		"type": "azurerm_subscription_policy_assignment",
		"name": "x",
		"change": {"actions": ["create"], "after": {}},
	}]}
	contains(msg, "azurerm_subscription_policy_assignment.x")
}

test_deleted_assignment_ignored if {
	count(deny) == 0 with input as {"resource_changes": [{
		"address": "azurerm_management_group_policy_assignment.old",
		"type": "azurerm_management_group_policy_assignment",
		"name": "old",
		"change": {"actions": ["delete"], "after": null},
	}]}
}
