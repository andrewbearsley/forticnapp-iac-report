package policies.tf_pci_dss_3_5_1_rds_storage_encrypted

import rego.v1

input_type := "tf"

resource_type := "aws_db_instance"

default allow := false

allow if {
	input.storage_encrypted == true
}
