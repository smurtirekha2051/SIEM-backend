-- Indexes only; no data or columns change.
-- EPS and live-rate queries filter on arrival time, destination analytics on destinationIp.
-- CreateIndex
CREATE INDEX "LogEvent_receivedAt_idx" ON "LogEvent"("receivedAt");

-- CreateIndex
CREATE INDEX "LogEvent_destinationIp_timestamp_idx" ON "LogEvent"("destinationIp", "timestamp");
