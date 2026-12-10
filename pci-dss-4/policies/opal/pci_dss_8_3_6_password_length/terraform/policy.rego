package policies.tf_pci_dss_8_3_6_password_length

import rego.v1

input_type := "tf"

resource_type := "aws_iam_account_password_policy"

default allow := false

allow if {
	input.minimum_password_length >= 12
}
