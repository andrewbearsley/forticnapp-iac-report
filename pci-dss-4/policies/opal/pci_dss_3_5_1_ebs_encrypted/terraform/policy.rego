package policies.tf_pci_dss_3_5_1_ebs_encrypted

import rego.v1

input_type := "tf"

resource_type := "aws_ebs_volume"

default allow := false

allow if {
	input.encrypted == true
}
