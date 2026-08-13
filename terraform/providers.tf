# api_key/app_key are deliberately absent: the provider reads them itself from the
# DD_API_KEY/DD_APP_KEY environment variables, which is what .env already provides.
provider "datadog" {
  api_url = "https://api.${var.datadog_site}/"
}
