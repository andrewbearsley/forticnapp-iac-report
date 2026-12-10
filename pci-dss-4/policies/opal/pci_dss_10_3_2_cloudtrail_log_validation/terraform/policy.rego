package policies.tf_pci_dss_10_3_2_cloudtrail_log_validation

import rego.v1

input_type := "tf"

resource_type := "aws_cloudtrail"

default allow := false

allow if {
	input.enable_log_file_validation == true
}
