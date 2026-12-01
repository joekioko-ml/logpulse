events_path <- file.path("reports", "events.csv")
alerts_path <- file.path("reports", "alerts.csv")

if (!file.exists(events_path) || !file.exists(alerts_path)) {
  stop("Expected reports/events.csv and reports/alerts.csv. Run LogPulse with --report first.")
}

events <- read.csv(events_path, stringsAsFactors = FALSE)
alerts <- read.csv(alerts_path, stringsAsFactors = FALSE)

cat("LogPulse Statistical Report\n")
cat("===========================\n")
cat(sprintf("Total traffic volume: %d events\n", nrow(events)))

if (nrow(events) == 0) {
  cat("Error rate: 0.00%\n")
  cat("Top 5 most active IPs: no events available\n")
  cat("Status code breakdown: no events available\n")
  cat("Traffic outlier threshold (mean + 2*sd): not available\n")

  png(file.path("reports", "status_distribution.png"), width = 900, height = 600)
  plot.new()
  title("HTTP Status Distribution")
  text(0.5, 0.5, "No event data available")
  dev.off()

  png(file.path("reports", "ip_activity.png"), width = 900, height = 600)
  plot.new()
  title("Top Source IP Activity")
  text(0.5, 0.5, "No event data available")
  dev.off()
  quit(status = 0)
}

error_rate <- 100 * sum(events$status_code >= 400) / nrow(events)
cat(sprintf("Error rate: %.2f%%\n", error_rate))

ip_counts <- sort(table(events$ip_address), decreasing = TRUE)
top_ips <- head(ip_counts, 5)
cat("Top 5 most active IPs:\n")
for (ip in names(top_ips)) {
  cat(sprintf("  %s: %d events\n", ip, top_ips[[ip]]))
}

status_counts <- table(events$status_code)
cat("Status code breakdown:\n")
for (status in names(status_counts)) {
  cat(sprintf("  %s: %d events\n", status, status_counts[[status]]))
}

activity_values <- as.numeric(ip_counts)
activity_mean <- mean(activity_values)
activity_sd <- if (length(activity_values) > 1) sd(activity_values) else 0
outlier_threshold <- activity_mean + 2 * activity_sd
outliers <- names(ip_counts)[activity_values > outlier_threshold]
cat(sprintf("Traffic outlier threshold (mean + 2*sd): %.2f\n", outlier_threshold))
if (length(outliers) == 0) {
  cat("Traffic outliers: none\n")
} else {
  cat(sprintf("Traffic outliers: %s\n", paste(outliers, collapse = ", ")))
}

status_colors <- ifelse(as.numeric(names(status_counts)) >= 500, "firebrick3",
                        ifelse(as.numeric(names(status_counts)) >= 400, "darkorange2", "steelblue3"))
png(file.path("reports", "status_distribution.png"), width = 900, height = 600)
par(mar = c(6, 5, 4, 2) + 0.1)
barplot(status_counts, col = status_colors, border = NA,
        main = "HTTP Status Distribution", xlab = "HTTP status code", ylab = "Events")
legend("topright", legend = c("Success/redirect", "Client error", "Server error"),
       fill = c("steelblue3", "darkorange2", "firebrick3"), bty = "n")
dev.off()

top_activity <- head(ip_counts, 10)
flagged_ips <- if (nrow(alerts) == 0) character(0) else alerts$ip_address
activity_colors <- ifelse(names(top_activity) %in% flagged_ips, "firebrick3", "steelblue3")
png(file.path("reports", "ip_activity.png"), width = 900, height = 600)
par(mar = c(5, 12, 4, 2) + 0.1)
barplot(top_activity, horiz = TRUE, las = 1, col = activity_colors, border = NA,
        main = "Top Source IP Activity", xlab = "Events", ylab = "Source IP")
legend("bottomright", legend = c("Normal activity", "Flagged brute-force suspect"),
       fill = c("steelblue3", "firebrick3"), bty = "n")
dev.off()

cat("Charts saved to reports/status_distribution.png and reports/ip_activity.png\n")
