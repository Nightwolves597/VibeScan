# INTENTIONALLY INSECURE TEST MATERIAL. NEVER APPLY.
provider "aws" {
  region     = "us-east-1"
  access_key = "AKIAFAKEFAKEFAKEFAKE"
  secret_key = "FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfake"
}

resource "aws_security_group" "web" {
  name = "vibeshop-web"

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "uploads" {
  bucket = "vibeshop-user-uploads"
  acl    = "public-read-write"
}

resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket                  = aws_s3_bucket.uploads.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_db_instance" "main" {
  identifier          = "vibeshop"
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "admin"
  password            = "FAKE-rds-password-0000"
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
}

resource "aws_instance" "web" {
  ami                         = "ami-00000000000000000"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.web.id]

  metadata_options {
    http_tokens = "optional"
  }

  root_block_device {
    encrypted = false
  }

  user_data = <<-EOT
    #!/bin/bash
    export DB_PASSWORD=FAKE-rds-password-0000
  EOT
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 20
  encrypted         = false
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:000000000000:loadbalancer/app/vibeshop/0000"
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/vibeshop/0000"
  }
}

resource "aws_cloudtrail" "audit" {
  name                  = "vibeshop"
  s3_bucket_name        = aws_s3_bucket.uploads.id
  enable_log_file_validation = false
}
