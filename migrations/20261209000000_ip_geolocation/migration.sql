-- CreateTable
CREATE TABLE "IpGeolocation" (
    "ip" TEXT NOT NULL,
    "latitude" DOUBLE PRECISION NOT NULL,
    "longitude" DOUBLE PRECISION NOT NULL,
    "countryCode" TEXT,
    "country" TEXT,
    "region" TEXT,
    "city" TEXT,
    "asn" TEXT,
    "org" TEXT,
    "timezone" TEXT,
    "provider" TEXT NOT NULL,
    "checkedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "IpGeolocation_pkey" PRIMARY KEY ("ip")
);

-- CreateIndex
CREATE INDEX "IpGeolocation_countryCode_idx" ON "IpGeolocation"("countryCode");
