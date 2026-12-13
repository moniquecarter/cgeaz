package main

import rego.v1

account(name, after) := {"resource_changes": [{
	"address": sprintf("azurerm_storage_account.%s", [name]),
	"type": "azurerm_storage_account",
	"name": name,
	"change": {"actions": ["create"], "after": after},
}]}

hardened := {"allow_nested_items_to_be_public": false, "shared_access_key_enabled": false}

test_hardened_account_passes if {
	count(deny) == 0 with input as account("evidence", hardened)
}

test_public_blob_fails if {
	some msg in deny with input as account("evidence", object.union(hardened, {"allow_nested_items_to_be_public": true}))
	contains(msg, "must not allow public blob access")
}

test_shared_key_fails if {
	some msg in deny with input as account("evidence", object.union(hardened, {"shared_access_key_enabled": true}))
	contains(msg, "shared key access must be disabled")
}

# Documented exception (RA-001): the Functions runtime needs shared keys.
test_func_runtime_shared_key_allowed if {
	count(deny) == 0 with input as account("func_internal", object.union(hardened, {"shared_access_key_enabled": true}))
}

# The exception covers shared keys only, never public blobs.
test_func_runtime_public_blob_still_fails if {
	some msg in deny with input as account("func_internal", object.union(hardened, {"allow_nested_items_to_be_public": true}))
	contains(msg, "public blob access")
}
