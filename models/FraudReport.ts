import { Schema, models, model } from "mongoose";

const FraudReportSchema = new Schema(
  {
    ipAddress: {
      type: String,
      required: true,
    },

    score: {
      type: Number,
      required: true,
      min: 0,
      max: 100,
    },

    riskLevel: {
      type: String,
      enum: ["Low", "Medium", "High"],
      required: true,
    },

    decision: {
      type: String,
      enum: ["Allow", "Challenge", "Block"],
      default: "Allow",
    },

    confidence: {
      type: String,
      enum: ["Low", "Medium", "High"],
      default: "Medium",
    },

    categoryScores: {
      network: { type: Number, default: 0 },
      captcha: { type: Number, default: 0 },
      device: { type: Number, default: 0 },
      consistency: { type: Number, default: 0 },
    },

    ipqsScore: {
      type: Number,
      default: null,
    },

    vpn: Boolean,
    proxy: Boolean,
    tor: Boolean,
    activeVpn: Boolean,
    activeTor: Boolean,
    botStatus: Boolean,
    isCrawler: Boolean,
    recentAbuse: Boolean,
    datacenter: Boolean,
    webdriver: Boolean,

    captchaStatus: {
      type: String,
      enum: ["verified", "failed", "missing", "not_configured"],
      default: "not_configured",
    },

    captchaErrorCodes: {
      type: [String],
      default: [],
    },

    country: String,
    connectionType: String,
    timezone: String,
    browserTimezone: String,
    isp: String,
    organization: String,
    asn: Number,
    scoreSource: String,

    factors: {
      type: [Schema.Types.Mixed],
      default: [],
    },

    ipqsRequestId: String,
  },
  {
    timestamps: true,
  }
);

FraudReportSchema.index({ ipAddress: 1, createdAt: -1 });

const FraudReport =
  models.FraudReport || model("FraudReport", FraudReportSchema);

export default FraudReport;
