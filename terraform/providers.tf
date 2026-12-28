provider "aws" {
  region = var.region

  default_tags {
    tags = local.tags
  }
}

# IAM is a global service: its CloudTrail events reach EventBridge in us-east-1
# only, so the root access key rule and its function live there.
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"

  default_tags {
    tags = local.tags
  }
}
