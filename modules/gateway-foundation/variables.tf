variable "resource_group_name" { type = string }
variable "resource_group_id" { type = string }
variable "location" { type = string }
variable "alert_email" { type = string }
variable "monthly_budget_cad" {
  type    = number
  default = 20
}
variable "tags" { type = map(string) }
