package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type TargetSpec struct {
	Domain      string `json:"domain"`
	DisplayName string `json:"displayName"`
	Category    string `json:"category"`
	ProbeSsh    bool   `json:"probeSsh"`
}

// LoadTargets reads externalized scan targets from JSON (e.g. ../data/targets.json),
// falling back to the built-in CuratedTopSaasTargets when path is empty or absent.
func LoadTargets(path string) ([]TargetSpec, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return CuratedTopSaasTargets, nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return CuratedTopSaasTargets, nil
		}
		return nil, fmt.Errorf("read targets file %s: %w", p, err)
	}
	var loaded []TargetSpec
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, fmt.Errorf("parse targets JSON %s: %w", p, err)
	}
	if len(loaded) == 0 {
		return nil, fmt.Errorf("targets file %s contained 0 targets", p)
	}
	return loaded, nil
}

// CuratedTopSaasTargets holds 114 high-profile B2B SaaS, AI Labs, DevTools,
// Cloud & CDN, Auth & Identity, Payments & FinTech, Security & GRC, and
// Productivity endpoints (mirrored in ../data/targets.json for Wave B expansion).
var CuratedTopSaasTargets = []TargetSpec{
	// AI Labs (18)
	{Domain: "openai.com", DisplayName: "OpenAI", Category: "AI Labs"},
	{Domain: "api.openai.com", DisplayName: "OpenAI API", Category: "AI Labs"},
	{Domain: "chatgpt.com", DisplayName: "ChatGPT", Category: "AI Labs"},
	{Domain: "anthropic.com", DisplayName: "Anthropic", Category: "AI Labs"},
	{Domain: "api.anthropic.com", DisplayName: "Anthropic API", Category: "AI Labs"},
	{Domain: "claude.ai", DisplayName: "Claude", Category: "AI Labs"},
	{Domain: "gemini.google.com", DisplayName: "Google Gemini", Category: "AI Labs"},
	{Domain: "aistudio.google.com", DisplayName: "Google AI Studio", Category: "AI Labs"},
	{Domain: "deepmind.google", DisplayName: "Google DeepMind", Category: "AI Labs"},
	{Domain: "huggingface.co", DisplayName: "Hugging Face", Category: "AI Labs", ProbeSsh: true},
	{Domain: "perplexity.ai", DisplayName: "Perplexity", Category: "AI Labs"},
	{Domain: "mistral.ai", DisplayName: "Mistral AI", Category: "AI Labs"},
	{Domain: "cohere.com", DisplayName: "Cohere", Category: "AI Labs"},
	{Domain: "deepseek.com", DisplayName: "DeepSeek", Category: "AI Labs"},
	{Domain: "groq.com", DisplayName: "Groq", Category: "AI Labs"},
	{Domain: "together.ai", DisplayName: "Together AI", Category: "AI Labs"},
	{Domain: "replicate.com", DisplayName: "Replicate", Category: "AI Labs"},
	{Domain: "openrouter.ai", DisplayName: "OpenRouter", Category: "AI Labs"},

	// DevTools (22)
	{Domain: "github.com", DisplayName: "GitHub", Category: "DevTools", ProbeSsh: true},
	{Domain: "api.github.com", DisplayName: "GitHub API", Category: "DevTools"},
	{Domain: "gitlab.com", DisplayName: "GitLab", Category: "DevTools", ProbeSsh: true},
	{Domain: "bitbucket.org", DisplayName: "Bitbucket", Category: "DevTools", ProbeSsh: true},
	{Domain: "codeberg.org", DisplayName: "Codeberg", Category: "DevTools", ProbeSsh: true},
	{Domain: "cursor.com", DisplayName: "Cursor", Category: "DevTools"},
	{Domain: "vercel.com", DisplayName: "Vercel", Category: "DevTools"},
	{Domain: "supabase.com", DisplayName: "Supabase", Category: "DevTools"},
	{Domain: "neon.tech", DisplayName: "Neon Postgres", Category: "DevTools"},
	{Domain: "planetscale.com", DisplayName: "PlanetScale", Category: "DevTools"},
	{Domain: "mongodb.com", DisplayName: "MongoDB", Category: "DevTools"},
	{Domain: "snowflake.com", DisplayName: "Snowflake", Category: "DevTools"},
	{Domain: "datadoghq.com", DisplayName: "Datadog", Category: "DevTools"},
	{Domain: "sentry.io", DisplayName: "Sentry", Category: "DevTools"},
	{Domain: "posthog.com", DisplayName: "PostHog", Category: "DevTools"},
	{Domain: "resend.com", DisplayName: "Resend", Category: "DevTools"},
	{Domain: "twilio.com", DisplayName: "Twilio", Category: "DevTools"},
	{Domain: "docker.com", DisplayName: "Docker", Category: "DevTools"},
	{Domain: "npmjs.org", DisplayName: "npm Registry", Category: "DevTools"},
	{Domain: "pypi.org", DisplayName: "PyPI", Category: "DevTools"},
	{Domain: "linear.app", DisplayName: "Linear", Category: "DevTools"},
	{Domain: "dive.vladyslavpodoliako.com", DisplayName: "Vlad's AI Playbook", Category: "DevTools"},

	// Cloud & CDN (17)
	{Domain: "cloudflare.com", DisplayName: "Cloudflare", Category: "Cloud & CDN"},
	{Domain: "api.cloudflare.com", DisplayName: "Cloudflare API", Category: "Cloud & CDN"},
	{Domain: "aws.amazon.com", DisplayName: "AWS", Category: "Cloud & CDN"},
	{Domain: "console.aws.amazon.com", DisplayName: "AWS Console", Category: "Cloud & CDN"},
	{Domain: "cloud.google.com", DisplayName: "Google Cloud", Category: "Cloud & CDN"},
	{Domain: "azure.microsoft.com", DisplayName: "Microsoft Azure", Category: "Cloud & CDN"},
	{Domain: "fastly.com", DisplayName: "Fastly", Category: "Cloud & CDN"},
	{Domain: "akamai.com", DisplayName: "Akamai", Category: "Cloud & CDN"},
	{Domain: "fly.io", DisplayName: "Fly.io", Category: "Cloud & CDN"},
	{Domain: "railway.com", DisplayName: "Railway", Category: "Cloud & CDN"},
	{Domain: "netlify.com", DisplayName: "Netlify", Category: "Cloud & CDN"},
	{Domain: "render.com", DisplayName: "Render", Category: "Cloud & CDN"},
	{Domain: "digitalocean.com", DisplayName: "DigitalOcean", Category: "Cloud & CDN"},
	{Domain: "hetzner.com", DisplayName: "Hetzner", Category: "Cloud & CDN"},
	{Domain: "oracle.com", DisplayName: "Oracle Cloud", Category: "Cloud & CDN"},
	{Domain: "ibm.com", DisplayName: "IBM Cloud", Category: "Cloud & CDN"},
	{Domain: "hashicorp.com", DisplayName: "HashiCorp", Category: "Cloud & CDN"},

	// Auth & Identity (11)
	{Domain: "okta.com", DisplayName: "Okta", Category: "Auth & Identity"},
	{Domain: "auth0.com", DisplayName: "Auth0", Category: "Auth & Identity"},
	{Domain: "clerk.com", DisplayName: "Clerk", Category: "Auth & Identity"},
	{Domain: "workos.com", DisplayName: "WorkOS", Category: "Auth & Identity"},
	{Domain: "stytch.com", DisplayName: "Stytch", Category: "Auth & Identity"},
	{Domain: "descope.com", DisplayName: "Descope", Category: "Auth & Identity"},
	{Domain: "pingidentity.com", DisplayName: "Ping Identity", Category: "Auth & Identity"},
	{Domain: "duo.com", DisplayName: "Cisco Duo", Category: "Auth & Identity"},
	{Domain: "yubico.com", DisplayName: "Yubico", Category: "Auth & Identity"},
	{Domain: "tailscale.com", DisplayName: "Tailscale", Category: "Auth & Identity"},
	{Domain: "teleport.dev", DisplayName: "Teleport", Category: "Auth & Identity"},

	// Payments & FinTech (15)
	{Domain: "stripe.com", DisplayName: "Stripe", Category: "Payments & FinTech"},
	{Domain: "api.stripe.com", DisplayName: "Stripe API", Category: "Payments & FinTech"},
	{Domain: "adyen.com", DisplayName: "Adyen", Category: "Payments & FinTech"},
	{Domain: "paypal.com", DisplayName: "PayPal", Category: "Payments & FinTech"},
	{Domain: "shopify.com", DisplayName: "Shopify", Category: "Payments & FinTech"},
	{Domain: "plaid.com", DisplayName: "Plaid", Category: "Payments & FinTech"},
	{Domain: "mercury.com", DisplayName: "Mercury", Category: "Payments & FinTech"},
	{Domain: "brex.com", DisplayName: "Brex", Category: "Payments & FinTech"},
	{Domain: "ramp.com", DisplayName: "Ramp", Category: "Payments & FinTech"},
	{Domain: "wise.com", DisplayName: "Wise", Category: "Payments & FinTech"},
	{Domain: "revolut.com", DisplayName: "Revolut", Category: "Payments & FinTech"},
	{Domain: "coinbase.com", DisplayName: "Coinbase", Category: "Payments & FinTech"},
	{Domain: "kraken.com", DisplayName: "Kraken", Category: "Payments & FinTech"},
	{Domain: "paddle.com", DisplayName: "Paddle", Category: "Payments & FinTech"},
	{Domain: "gusto.com", DisplayName: "Gusto", Category: "Payments & FinTech"},

	// Security & GRC (15)
	{Domain: "vanta.com", DisplayName: "Vanta", Category: "Security & GRC"},
	{Domain: "drata.com", DisplayName: "Drata", Category: "Security & GRC"},
	{Domain: "secureframe.com", DisplayName: "Secureframe", Category: "Security & GRC"},
	{Domain: "1password.com", DisplayName: "1Password", Category: "Security & GRC"},
	{Domain: "bitwarden.com", DisplayName: "Bitwarden", Category: "Security & GRC"},
	{Domain: "crowdstrike.com", DisplayName: "CrowdStrike", Category: "Security & GRC"},
	{Domain: "wiz.io", DisplayName: "Wiz", Category: "Security & GRC"},
	{Domain: "snyk.io", DisplayName: "Snyk", Category: "Security & GRC"},
	{Domain: "hackerone.com", DisplayName: "HackerOne", Category: "Security & GRC"},
	{Domain: "signal.org", DisplayName: "Signal", Category: "Security & GRC"},
	{Domain: "proton.me", DisplayName: "Proton", Category: "Security & GRC"},
	{Domain: "letsencrypt.org", DisplayName: "Let's Encrypt", Category: "Security & GRC"},
	{Domain: "digicert.com", DisplayName: "DigiCert", Category: "Security & GRC"},
	{Domain: "keyfactor.com", DisplayName: "Keyfactor", Category: "Security & GRC"},
	{Domain: "sandboxaq.com", DisplayName: "SandboxAQ", Category: "Security & GRC"},

	// Productivity & SaaS (16)
	{Domain: "notion.so", DisplayName: "Notion", Category: "Productivity & SaaS"},
	{Domain: "figma.com", DisplayName: "Figma", Category: "Productivity & SaaS"},
	{Domain: "slack.com", DisplayName: "Slack", Category: "Productivity & SaaS"},
	{Domain: "zoom.us", DisplayName: "Zoom", Category: "Productivity & SaaS"},
	{Domain: "atlassian.com", DisplayName: "Atlassian", Category: "Productivity & SaaS"},
	{Domain: "hubspot.com", DisplayName: "HubSpot", Category: "Productivity & SaaS"},
	{Domain: "salesforce.com", DisplayName: "Salesforce", Category: "Productivity & SaaS"},
	{Domain: "zendesk.com", DisplayName: "Zendesk", Category: "Productivity & SaaS"},
	{Domain: "intercom.com", DisplayName: "Intercom", Category: "Productivity & SaaS"},
	{Domain: "dropbox.com", DisplayName: "Dropbox", Category: "Productivity & SaaS"},
	{Domain: "box.com", DisplayName: "Box", Category: "Productivity & SaaS"},
	{Domain: "airtable.com", DisplayName: "Airtable", Category: "Productivity & SaaS"},
	{Domain: "zapier.com", DisplayName: "Zapier", Category: "Productivity & SaaS"},
	{Domain: "docusign.com", DisplayName: "DocuSign", Category: "Productivity & SaaS"},
	{Domain: "substack.com", DisplayName: "Substack", Category: "Productivity & SaaS"},
	{Domain: "apple.com", DisplayName: "Apple", Category: "Productivity & SaaS"},
}
