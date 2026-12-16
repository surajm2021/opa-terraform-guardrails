# No ingress from the whole internet to administrative or data ports.
#
# Checks every way Terraform can open a security group:
# - inline `ingress` blocks on aws_security_group;
# - aws_security_group_rule with type = "ingress";
# - aws_vpc_security_group_ingress_rule (one CIDR per rule).
#
# A rule is a problem when its source is 0.0.0.0/0 or ::/0 and either it allows
# every protocol, or its TCP/UDP port range includes a sensitive port. Web ports
# (80, 443) are not sensitive. Egress rules are not checked.
#
# Override the port list with data.guardrails.sensitive_ports, a map of port
# number (as a string) to a short service name.
package terraform.aws.network

import data.lib.terraform as tf

default sensitive_ports := {
	"22": "SSH",
	"23": "Telnet",
	"135": "MS RPC",
	"445": "SMB",
	"1433": "SQL Server",
	"1521": "Oracle",
	"2375": "Docker API",
	"2376": "Docker API (TLS)",
	"3306": "MySQL",
	"3389": "RDP",
	"5432": "PostgreSQL",
	"5601": "Kibana",
	"6379": "Redis",
	"6443": "Kubernetes API",
	"9200": "Elasticsearch",
	"11211": "Memcached",
	"27017": "MongoDB",
}

sensitive_ports := data.guardrails.sensitive_ports

open_cidrs := {"0.0.0.0/0", "::/0"}

all_protocols := {"-1", "all"}

port_protocols := {"tcp", "udp", "6", "17"}

list(obj, key) := value if {
	value := obj[key]
	is_array(value)
} else := []

number(value, fallback) := value if {
	is_number(value)
} else := fallback

protocol(value) := lower(format_int(value, 10)) if {
	is_number(value)
} else := lower(value) if {
	is_string(value)
} else := "-1"

# One entry per (resource, rule, open source CIDR).
ingress contains rule if {
	some rc in tf.resources("aws_security_group")
	some block in list(rc.change.after, "ingress")
	some cidr in array.concat(list(block, "cidr_blocks"), list(block, "ipv6_cidr_blocks"))
	cidr in open_cidrs
	rule := normalise(rc, block, cidr, block.protocol)
}

ingress contains rule if {
	some rc in tf.resources("aws_security_group_rule")
	tf.attr(rc, "type", "") == "ingress"
	after := rc.change.after
	some cidr in array.concat(list(after, "cidr_blocks"), list(after, "ipv6_cidr_blocks"))
	cidr in open_cidrs
	rule := normalise(rc, after, cidr, after.protocol)
}

ingress contains rule if {
	some rc in tf.resources("aws_vpc_security_group_ingress_rule")
	after := rc.change.after
	some key in ["cidr_ipv4", "cidr_ipv6"]
	cidr := tf.attr(rc, key, "")
	cidr in open_cidrs
	rule := normalise(rc, after, cidr, after.ip_protocol)
}

normalise(rc, source, cidr, proto) := {
	"address": rc.address,
	"cidr": cidr,
	"protocol": protocol(proto),
	"from": number(object.get(source, "from_port", null), 0),
	"to": number(object.get(source, "to_port", null), 65535),
}

exposed_ports(rule) := sort([port |
	some key in object.keys(sensitive_ports)
	port := to_number(key)
	rule.from <= port
	port <= rule.to
])

service(port) := sprintf("%d (%s)", [port, sensitive_ports[sprintf("%d", [port])]])

port_range(rule) := sprintf("port %d", [rule.from]) if {
	rule.from == rule.to
} else := sprintf("ports %d-%d", [rule.from, rule.to])

deny contains msg if {
	some rule in ingress
	rule.protocol in all_protocols
	msg := concat("", [rule.address, ": ingress from ", rule.cidr, " allows all ports and protocols"])
}

deny contains msg if {
	some rule in ingress
	rule.protocol in port_protocols
	ports := exposed_ports(rule)
	count(ports) > 0
	services := [service(port) | some port in ports]
	msg := concat("", [
		rule.address, ": ingress from ", rule.cidr, " on ", port_range(rule),
		" exposes ", concat(", ", services),
	])
}
