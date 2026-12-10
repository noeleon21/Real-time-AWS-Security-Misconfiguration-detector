provider "aws" {
  region  = var.aws_region
  profile = "oidc-permission-928985689703"

  default_tags {
    tags = merge(var.tags, {
      Project   = var.project_name
      ManagedBy = "Terraform"
    })
  }
}
