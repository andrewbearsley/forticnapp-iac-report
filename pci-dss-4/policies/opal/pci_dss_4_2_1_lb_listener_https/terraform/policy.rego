package policies.tf_pci_dss_4_2_1_lb_listener_https

import rego.v1

input_type := "tf"

resource_type := "aws_lb_listener"

deny contains msg if {
	input.protocol == "HTTP"
	not redirects_to_https
	msg := "Listener serves HTTP without a redirect to HTTPS"
}

redirects_to_https if {
	some action in input.default_action
	action.type == "redirect"
}
