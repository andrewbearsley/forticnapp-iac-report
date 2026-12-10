package policies.tf_pci_dss_1_3_1_sg_public_ingress

import rego.v1

input_type := "tf"

resource_type := "aws_security_group"

deny contains msg if {
	some rule in input.ingress
	some cidr in rule.cidr_blocks
	cidr == "0.0.0.0/0"
	msg := "Ingress rule open to 0.0.0.0/0"
}
