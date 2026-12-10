variable "location" {
  type        = string
  default     = "canadacentral"
  description = "Primary Canadian Azure region"
}

variable "alert_email" {
  type        = string
  default     = "secops-alerts@example.com"
  description = "FinOps alert email"
}

variable "monthly_budget_cad" {
  type        = number
  default     = 10
  description = "Monthly FinOps budget threshold (strict <= $10 CAD tax-inclusive lab cap)"
}
