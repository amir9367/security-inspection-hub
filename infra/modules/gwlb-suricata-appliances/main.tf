data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023*-x86_64"]
  }
}

resource "aws_security_group" "suricata_appliance" {
  name        = "${var.name_prefix}-gwlb-suricata-sg"
  description = "GWLB GENEVE (UDP 6081) and health-check only; zero SSH/public ingress"
  vpc_id      = var.vpc_id

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-gwlb-suricata-sg"
  })
}

# GENEVE encapsulation traffic strictly from Inspection VPC CIDR
resource "aws_vpc_security_group_ingress_rule" "geneve" {
  security_group_id = aws_security_group.suricata_appliance.id
  cidr_ipv4         = var.vpc_cidr
  from_port         = 6081
  to_port           = 6081
  ip_protocol       = "udp"
  description       = "GWLB GENEVE encapsulated traffic"
}

# GWLB TCP health check strictly from Inspection VPC CIDR
resource "aws_vpc_security_group_ingress_rule" "health_check" {
  security_group_id = aws_security_group.suricata_appliance.id
  cidr_ipv4         = var.vpc_cidr
  from_port         = 8080
  to_port           = 8080
  ip_protocol       = "tcp"
  description       = "GWLB appliance health check"
}

resource "aws_vpc_security_group_egress_rule" "all_outbound" {
  #checkov:skip=CKV_AWS_382:GWLB Suricata appliances require outbound GENEVE return traffic and HTTPS to AWS SSM/S3 endpoints
  security_group_id = aws_security_group.suricata_appliance.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
  description       = "Return GENEVE traffic and AWS SSM/S3 rule pulls"
}

resource "aws_iam_role" "appliance" {
  name = "${var.name_prefix}-suricata-appliance-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = var.tags
}

resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.appliance.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "rule_bundle_read" {
  name = "${var.name_prefix}-suricata-rule-bundle-read"
  role = aws_iam_role.appliance.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:ListBucket"]
        Resource = [
          var.rules_bucket_arn,
          "${var.rules_bucket_arn}/*"
        ]
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [var.kms_key_arn]
      }
    ]
  })
}

resource "aws_iam_instance_profile" "appliance" {
  name = "${var.name_prefix}-suricata-appliance-profile"
  role = aws_iam_role.appliance.name
}

resource "aws_launch_template" "suricata" {
  name_prefix   = "${var.name_prefix}-suricata-"
  image_id      = data.aws_ami.al2023.id
  instance_type = var.instance_type

  iam_instance_profile {
    arn = aws_iam_instance_profile.appliance.arn
  }

  vpc_security_group_ids = [aws_security_group.suricata_appliance.id]

  # Regulated baseline: Enforce IMDSv2 strictly
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_size           = 30
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = var.kms_key_arn
      delete_on_termination = true
    }
  }

  user_data = base64encode(templatefile("${path.module}/user_data.sh.tftpl", {
    rules_bucket = var.rules_bucket_name
    rules_prefix = var.rules_s3_prefix
  }))

  tag_specifications {
    resource_type = "instance"
    tags = merge(var.tags, {
      Name = "${var.name_prefix}-suricata-ips"
      Role = "automated-firewall-appliance"
    })
  }
}

resource "aws_lb" "gwlb" {
  #checkov:skip=CKV_AWS_91:AWS Gateway Load Balancer does not support ELB access logs; traffic is audited via VPC Flow Logs and Suricata alerts
  #checkov:skip=CKV_AWS_150:Deletion protection is enabled by default and in production; intentionally configurable for ephemeral staging
  name                             = substr("${var.name_prefix}-gwlb", 0, 32)
  load_balancer_type               = "gateway"
  enable_cross_zone_load_balancing = true
  enable_deletion_protection       = var.delete_protection
  subnets                          = values(var.inspection_subnet_ids_by_az)

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-gwlb"
  })
}

resource "aws_lb_target_group" "suricata" {
  name        = substr("${var.name_prefix}-suricata-tg", 0, 32)
  port        = 6081
  protocol    = "GENEVE"
  vpc_id      = var.vpc_id
  target_type = "instance"

  health_check {
    port                = "8080"
    protocol            = "TCP"
    healthy_threshold   = 2
    unhealthy_threshold = 2
    interval            = 10
  }

  tags = var.tags
}

resource "aws_lb_listener" "gwlb" {
  #checkov:skip=CKV_AWS_2:AWS Gateway Load Balancer listeners forward L3 GENEVE traffic and do not support port or HTTPS protocol attributes
  load_balancer_arn = aws_lb.gwlb.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.suricata.arn
  }
}

resource "aws_autoscaling_group" "suricata" {
  name                = "${var.name_prefix}-suricata-asg"
  min_size            = var.min_size
  max_size            = var.max_size
  desired_capacity    = var.desired_capacity
  vpc_zone_identifier = values(var.inspection_subnet_ids_by_az)
  target_group_arns   = [aws_lb_target_group.suricata.arn]
  health_check_type   = "ELB"

  launch_template {
    id      = aws_launch_template.suricata.id
    version = "$Latest"
  }

  instance_refresh {
    strategy = "Rolling"
    preferences {
      min_healthy_percentage = 50
    }
  }

  dynamic "tag" {
    for_each = merge(var.tags, {
      Name = "${var.name_prefix}-suricata-ips"
      Role = "automated-firewall-appliance"
    })
    content {
      key                 = tag.key
      value               = tag.value
      propagate_at_launch = true
    }
  }
}

resource "aws_vpc_endpoint_service" "gwlb" {
  acceptance_required        = true
  gateway_load_balancer_arns = [aws_lb.gwlb.arn]

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-gwlb-service"
  })
}

resource "aws_vpc_endpoint" "gwlb_per_az" {
  for_each = var.inspection_subnet_ids_by_az

  service_name      = aws_vpc_endpoint_service.gwlb.service_name
  subnet_ids        = [each.value]
  vpc_endpoint_type = aws_vpc_endpoint_service.gwlb.service_type
  vpc_id            = var.vpc_id

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-gwlb-vpce-${each.key}"
  })
}

resource "aws_vpc_endpoint_connection_accepter" "gwlb_per_az" {
  for_each = aws_vpc_endpoint.gwlb_per_az

  vpc_endpoint_service_id = aws_vpc_endpoint_service.gwlb.id
  vpc_endpoint_id         = each.value.id
}
