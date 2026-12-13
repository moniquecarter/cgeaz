package main

import rego.v1

role(name, action) := {"resource_changes": [{
	"address": "azurerm_role_assignment.collector",
	"type": "azurerm_role_assignment",
	"name": "collector",
	"change": {"actions": [action], "after": {"role_definition_name": name}},
}]}

test_granular_role_passes if {
	count(deny) == 0 with input as role("Cosmos DB Built-in Data Contributor", "create")
}

test_owner_fails if {
	some msg in deny with input as role("Owner", "create")
	contains(msg, "not a whitelist")
}

test_contributor_fails if {
	some msg in deny with input as role("Contributor", "create")
	contains(msg, "Contributor")
}

test_deleting_broad_role_allowed if {
	count(deny) == 0 with input as {"resource_changes": [{
		"address": "azurerm_role_assignment.old",
		"type": "azurerm_role_assignment",
		"name": "old",
		"change": {"actions": ["delete"], "after": null},
	}]}
}
