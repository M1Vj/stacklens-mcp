export type TechCategory =
  | "framework"
  | "cms"
  | "cdn"
  | "analytics"
  | "payments"
  | "js_library"
  | "hosting"
  | "ecommerce"
  | "auth"
  | "monitoring";

export interface TechSignature {
  slug: string;
  name: string;
  category: TechCategory;
  headers?: Array<{ name: string; pattern?: RegExp }>;
  meta?: Array<{ name: string; pattern: RegExp }>;
  scripts?: RegExp[];
  links?: RegExp[];
  html?: RegExp[];
  cookies?: RegExp[];
}

export const TECH_SIGNATURES: readonly TechSignature[] = [
  // ==================== FRAMEWORKS (22) ====================
  {
    slug: "nextjs",
    name: "Next.js",
    category: "framework",
    headers: [{ name: "x-powered-by", pattern: /\bnext\.js\b/i }, { name: "x-nextjs-cache" }, { name: "x-nextjs-matched-path" }],
    scripts: [/\/_next\/static\//i],
    html: [/<script\b[^>]*\bid=["']__NEXT_DATA__["']/i, /__next_f\.push\(/],
  },
  {
    slug: "nuxtjs",
    name: "Nuxt.js",
    category: "framework",
    headers: [{ name: "x-powered-by", pattern: /\bnuxt\b/i }],
    scripts: [/\/_nuxt\//i],
    html: [/\bid=["']__nuxt["']/i, /window\.__NUXT__/],
  },
  {
    slug: "astro",
    name: "Astro",
    category: "framework",
    meta: [{ name: "generator", pattern: /\bastro\b/i }],
    html: [/<astro-island\b/i, /\bdata-astro-cid-/i],
  },
  {
    slug: "sveltekit",
    name: "SvelteKit",
    category: "framework",
    scripts: [/\/_app\/immutable\//i],
    html: [/__sveltekit_/i, /data-sveltekit-hydrate/i],
  },
  {
    slug: "remix",
    name: "Remix",
    category: "framework",
    html: [/window\.__remixContext\b/, /window\.__remixManifest\b/],
  },
  {
    slug: "gatsby",
    name: "Gatsby",
    category: "framework",
    meta: [{ name: "generator", pattern: /\bgatsby\b/i }],
    html: [/\bid=["']___gatsby["']/i],
  },
  {
    slug: "react",
    name: "React",
    category: "framework",
    scripts: [/(?:^|\/)react(?:\.production|\.development)?(?:\.min)?\.js(?:[?#]|$)/i, /react-dom(?:\.production)?(?:\.min)?\.js/i],
    html: [/\bdata-reactroot\b/i, /\bdata-reactid\b/i],
  },
  {
    slug: "vuejs",
    name: "Vue.js",
    category: "framework",
    scripts: [/(?:^|\/)vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js(?:[?#]|$)/i],
    html: [/\bdata-v-[0-9a-f]{6,10}\b/i, /\bdata-server-rendered=["']true["']/i],
  },
  {
    slug: "angular",
    name: "Angular",
    category: "framework",
    html: [/\bng-version=["'][\d.]+["']/i, /\b_ngcontent-/i, /<app-root\b/i],
  },
  {
    slug: "solidjs",
    name: "SolidJS",
    category: "framework",
    html: [/\bdata-hk=["'][0-9-]+["']/i, /_\$HY\b/],
  },
  {
    slug: "qwik",
    name: "Qwik",
    category: "framework",
    html: [/\bq:container=/i, /\bq:version=/i],
  },
  {
    slug: "express",
    name: "Express",
    category: "framework",
    headers: [{ name: "x-powered-by", pattern: /^express$/i }],
    cookies: [/^connect\.sid$/i],
  },
  {
    slug: "django",
    name: "Django",
    category: "framework",
    cookies: [/^csrftoken$/i, /^django_language$/i],
    html: [/name=["']csrfmiddlewaretoken["']/i],
  },
  {
    slug: "ruby-on-rails",
    name: "Ruby on Rails",
    category: "framework",
    headers: [{ name: "x-powered-by", pattern: /\bphusion passenger\b/i }, { name: "x-runtime", pattern: /^\d+\.\d+$/ }],
    meta: [{ name: "csrf-param", pattern: /^authenticity_token$/i }],
    cookies: [/_rails_session$/i],
  },
  {
    slug: "laravel",
    name: "Laravel",
    category: "framework",
    cookies: [/^laravel_session$/i, /^XSRF-TOKEN$/],
  },
  {
    slug: "aspnet",
    name: "ASP.NET",
    category: "framework",
    headers: [
      { name: "x-powered-by", pattern: /\basp\.net\b/i },
      { name: "x-aspnet-version" },
      { name: "x-aspnetmvc-version" },
    ],
    cookies: [/^ASP\.NET_SessionId$/i, /^\.AspNetCore\./i],
    html: [/name=["']__VIEWSTATE["']/i],
  },
  {
    slug: "spring-boot",
    name: "Spring Boot",
    category: "framework",
    headers: [{ name: "x-application-context" }],
    cookies: [/^JSESSIONID$/],
  },
  {
    slug: "phoenix",
    name: "Phoenix",
    category: "framework",
    html: [/\bdata-phx-main\b/i, /\bphx-connected\b/i],
  },
  {
    slug: "hugo",
    name: "Hugo",
    category: "framework",
    meta: [{ name: "generator", pattern: /\bhugo\b/i }],
  },
  {
    slug: "jekyll",
    name: "Jekyll",
    category: "framework",
    meta: [{ name: "generator", pattern: /\bjekyll\b/i }],
  },
  {
    slug: "eleventy",
    name: "Eleventy",
    category: "framework",
    meta: [{ name: "generator", pattern: /\beleventy\b/i }],
  },
  {
    slug: "php",
    name: "PHP",
    category: "framework",
    headers: [{ name: "x-powered-by", pattern: /\bphp(?:\/[\d.]+)?\b/i }],
    cookies: [/^PHPSESSID$/],
  },

  // ==================== CMS (11) ====================
  {
    slug: "wordpress",
    name: "WordPress",
    category: "cms",
    meta: [{ name: "generator", pattern: /\bwordpress\b/i }],
    scripts: [/\/wp-content\//i, /\/wp-includes\//i],
    links: [/\/wp-content\//i, /\/wp-json\/?/i],
    cookies: [/^wordpress_logged_in_/i, /^wp-settings-/i],
  },
  {
    slug: "webflow",
    name: "Webflow",
    category: "cms",
    meta: [{ name: "generator", pattern: /\bwebflow\b/i }],
    scripts: [/assets\.website-files\.com/i, /cdn\.prod\.website-files\.com/i],
    html: [/\bdata-wf-site=/i, /\bdata-wf-page=/i],
  },
  {
    slug: "ghost",
    name: "Ghost",
    category: "cms",
    meta: [{ name: "generator", pattern: /\bghost\b/i }],
    headers: [{ name: "x-powered-by", pattern: /\bghost\b/i }],
    scripts: [/\/public\/cards\.min\.js/i, /unpkg\.com\/@tryghost\/portal/i],
  },
  {
    slug: "squarespace",
    name: "Squarespace",
    category: "cms",
    headers: [{ name: "server", pattern: /\bsquarespace\b/i }, { name: "x-servedby", pattern: /\bsquarespace\b/i }],
    scripts: [/static\d*\.squarespace\.com/i],
    cookies: [/^crumb$/i, /^ss_cvr$/i],
  },
  {
    slug: "wix",
    name: "Wix",
    category: "cms",
    headers: [{ name: "x-wix-request-id" }],
    meta: [{ name: "generator", pattern: /\bwix\.com\b/i }],
    scripts: [/static\.parastorage\.com/i, /static\.wixstatic\.com/i],
  },
  {
    slug: "drupal",
    name: "Drupal",
    category: "cms",
    headers: [{ name: "x-generator", pattern: /\bdrupal\b/i }, { name: "x-drupal-cache" }],
    meta: [{ name: "generator", pattern: /\bdrupal\b/i }],
    html: [/data-drupal-selector=/i],
  },
  {
    slug: "contentful",
    name: "Contentful",
    category: "cms",
    links: [/images\.ctfassets\.net/i],
    html: [/images\.ctfassets\.net/i, /cdn\.contentful\.com/i],
  },
  {
    slug: "sanity",
    name: "Sanity",
    category: "cms",
    links: [/cdn\.sanity\.io/i],
    html: [/cdn\.sanity\.io\/images\//i],
  },
  {
    slug: "strapi",
    name: "Strapi",
    category: "cms",
    headers: [{ name: "x-powered-by", pattern: /\bstrapi\b/i }],
  },
  {
    slug: "framer",
    name: "Framer",
    category: "cms",
    meta: [{ name: "generator", pattern: /\bframer\b/i }],
    scripts: [/framerusercontent\.com/i],
    html: [/data-framer-hydrate-v2/i, /framerusercontent\.com/i],
  },
  {
    slug: "hubspot-cms",
    name: "HubSpot CMS",
    category: "cms",
    headers: [{ name: "x-hs-content-group-id" }],
    scripts: [/js\.hs-scripts\.com/i, /js\.hsforms\.net/i],
    cookies: [/^hubspotutk$/i, /^__hstc$/i],
  },

  // ==================== ECOMMERCE (4) ====================
  {
    slug: "shopify",
    name: "Shopify",
    category: "ecommerce",
    headers: [{ name: "x-shopid" }, { name: "x-shopify-stage" }, { name: "x-sorting-hat-shopid" }],
    scripts: [/cdn\.shopify\.com/i],
    cookies: [/^_shopify_y$/i, /^_shopify_s$/i, /^cart_sig$/i],
  },
  {
    slug: "woocommerce",
    name: "WooCommerce",
    category: "ecommerce",
    meta: [{ name: "generator", pattern: /\bwoocommerce\b/i }],
    scripts: [/\/plugins\/woocommerce\//i],
    cookies: [/^woocommerce_cart_hash$/i, /^wp_woocommerce_session_/i],
  },
  {
    slug: "magento",
    name: "Magento",
    category: "ecommerce",
    headers: [{ name: "x-magento-cache-debug" }, { name: "x-magento-tags" }],
    scripts: [/mage\/cookies/i, /\/static\/version\d+\/frontend\//i],
    cookies: [/^mage-cache-sessid$/i],
  },
  {
    slug: "bigcommerce",
    name: "BigCommerce",
    category: "ecommerce",
    headers: [{ name: "x-bc-storefront-type" }],
    scripts: [/cdn\d+\.bigcommerce\.com/i],
    cookies: [/^SHOP_SESSION_TOKEN$/i],
  },

  // ==================== CDNs (10) ====================
  {
    slug: "cloudflare",
    name: "Cloudflare",
    category: "cdn",
    headers: [
      { name: "cf-ray" },
      { name: "cf-cache-status" },
      { name: "server", pattern: /^cloudflare$/i },
    ],
    cookies: [/^__cf_bm$/i, /^cf_clearance$/i],
  },
  {
    slug: "fastly",
    name: "Fastly",
    category: "cdn",
    headers: [
      { name: "x-fastly-request-id" },
      { name: "fastly-restarts" },
      { name: "x-served-by", pattern: /^cache-[a-z0-9-]+/i },
    ],
  },
  {
    slug: "akamai",
    name: "Akamai",
    category: "cdn",
    headers: [
      { name: "x-akamai-transformed" },
      { name: "akamai-grn" },
      { name: "server", pattern: /\bakamaighost\b/i },
    ],
    cookies: [/^ak_bmsc$/i, /^bm_sz$/i],
  },
  {
    slug: "cloudfront",
    name: "Amazon CloudFront",
    category: "cdn",
    headers: [
      { name: "x-amz-cf-id" },
      { name: "x-amz-cf-pop" },
      { name: "via", pattern: /\bcloudfront\b/i },
    ],
  },
  {
    slug: "vercel-edge",
    name: "Vercel Edge Network",
    category: "cdn",
    headers: [{ name: "x-vercel-cache" }, { name: "x-vercel-id" }],
  },
  {
    slug: "netlify-edge",
    name: "Netlify Edge",
    category: "cdn",
    headers: [{ name: "x-nf-request-id" }, { name: "server", pattern: /^netlify$/i }],
  },
  {
    slug: "bunnycdn",
    name: "BunnyCDN",
    category: "cdn",
    headers: [{ name: "server", pattern: /\bbunnycdn\b/i }, { name: "cdn-pullzone" }],
  },
  {
    slug: "keycdn",
    name: "KeyCDN",
    category: "cdn",
    headers: [{ name: "server", pattern: /\bkeycdn-engine\b/i }],
  },
  {
    slug: "imperva",
    name: "Imperva",
    category: "cdn",
    headers: [{ name: "x-iinfo" }, { name: "x-cdn", pattern: /\bimperva|incapsula\b/i }],
    cookies: [/^incap_ses_/i, /^visid_incap_/i],
  },
  {
    slug: "sucuri",
    name: "Sucuri",
    category: "cdn",
    headers: [{ name: "x-sucuri-id" }, { name: "server", pattern: /\bsucuri\/cloudproxy\b/i }],
  },

  // ==================== ANALYTICS (12) ====================
  {
    slug: "google-analytics-4",
    name: "Google Analytics (GA4)",
    category: "analytics",
    scripts: [/googletagmanager\.com\/gtag\/js\?id=G-/i, /google-analytics\.com\/g\/collect/i],
    html: [/gtag\(\s*['"]config['"]\s*,\s*['"]G-[A-Z0-9]+['"]/i],
    cookies: [/^_ga_[A-Z0-9]+$/],
  },
  {
    slug: "google-tag-manager",
    name: "Google Tag Manager",
    category: "analytics",
    scripts: [/googletagmanager\.com\/gtm\.js\?id=GTM-/i],
    html: [/googletagmanager\.com\/ns\.html\?id=GTM-/i],
  },
  {
    slug: "plausible",
    name: "Plausible Analytics",
    category: "analytics",
    scripts: [/plausible\.io\/js\/script/i],
  },
  {
    slug: "fathom",
    name: "Fathom Analytics",
    category: "analytics",
    scripts: [/cdn\.usefathom\.com\/script\.js/i],
  },
  {
    slug: "posthog",
    name: "PostHog",
    category: "analytics",
    scripts: [/(?:us|eu|app)\.posthog\.com\/static\/array\.js/i, /us-assets\.i\.posthog\.com/i],
    html: [/posthog\.init\(/],
    cookies: [/^ph_phc_/i],
  },
  {
    slug: "mixpanel",
    name: "Mixpanel",
    category: "analytics",
    scripts: [/cdn\.mxpnl\.com\/libs\/mixpanel/i],
    html: [/mixpanel\.init\(/],
    cookies: [/^mp_.*_mixpanel$/i],
  },
  {
    slug: "segment",
    name: "Segment",
    category: "analytics",
    scripts: [/cdn\.segment\.com\/analytics\.js/i],
    cookies: [/^ajs_anonymous_id$/i, /^ajs_user_id$/i],
  },
  {
    slug: "amplitude",
    name: "Amplitude",
    category: "analytics",
    scripts: [/cdn\.amplitude\.com\/libs\/amplitude/i, /cdn\.amplitude\.com\/script\//i],
  },
  {
    slug: "hotjar",
    name: "Hotjar",
    category: "analytics",
    scripts: [/static\.hotjar\.com\/c\/hotjar-/i],
    cookies: [/^_hjSessionUser_/i],
  },
  {
    slug: "microsoft-clarity",
    name: "Microsoft Clarity",
    category: "analytics",
    scripts: [/clarity\.ms\/tag\//i],
    cookies: [/^_clck$/i, /^_clsk$/i],
  },
  {
    slug: "matomo",
    name: "Matomo",
    category: "analytics",
    scripts: [/\/matomo\.js(?:[?#]|$)/i, /\/piwik\.js(?:[?#]|$)/i],
    cookies: [/^_pk_id\./i],
  },
  {
    slug: "cloudflare-web-analytics",
    name: "Cloudflare Web Analytics",
    category: "analytics",
    scripts: [/static\.cloudflareinsights\.com\/beacon\.min\.js/i],
  },

  // ==================== PAYMENTS (8) ====================
  {
    slug: "stripe",
    name: "Stripe",
    category: "payments",
    scripts: [/js\.stripe\.com\/v\d/i, /checkout\.stripe\.com/i],
    cookies: [/^__stripe_mid$/i, /^__stripe_sid$/i],
  },
  {
    slug: "paypal",
    name: "PayPal",
    category: "payments",
    scripts: [/paypal\.com\/sdk\/js/i, /paypalobjects\.com\/api\/checkout/i],
  },
  {
    slug: "braintree",
    name: "Braintree",
    category: "payments",
    scripts: [/js\.braintreegateway\.com/i],
  },
  {
    slug: "paddle",
    name: "Paddle",
    category: "payments",
    scripts: [/cdn\.paddle\.com\/paddle\//i],
  },
  {
    slug: "lemon-squeezy",
    name: "Lemon Squeezy",
    category: "payments",
    scripts: [/app\.lemonsqueezy\.com\/js\/lemon\.js/i, /assets\.lemonsqueezy\.com/i],
  },
  {
    slug: "square",
    name: "Square",
    category: "payments",
    scripts: [/web\.squarecdn\.com/i, /js\.squareup\.com/i],
  },
  {
    slug: "adyen",
    name: "Adyen",
    category: "payments",
    scripts: [/checkoutshopper-(?:live|test)\.adyen\.com/i],
  },
  {
    slug: "razorpay",
    name: "Razorpay",
    category: "payments",
    scripts: [/checkout\.razorpay\.com\/v1\/checkout\.js/i],
  },

  // ==================== JS LIBRARIES & UI (10) ====================
  {
    slug: "tailwindcss",
    name: "Tailwind CSS",
    category: "js_library",
    scripts: [/cdn\.tailwindcss\.com/i],
    links: [/tailwindcss(?:\.min)?\.css/i],
    html: [/--tw-border-spacing-x:/, /--tw-ring-offset-shadow:/],
  },
  {
    slug: "bootstrap",
    name: "Bootstrap",
    category: "js_library",
    scripts: [/bootstrap(?:\.bundle)?(?:\.min)?\.js/i],
    links: [/bootstrap(?:\.min)?\.css/i],
  },
  {
    slug: "jquery",
    name: "jQuery",
    category: "js_library",
    scripts: [/(?:^|\/)jquery(?:-\d[\d.]*)?(?:\.slim)?(?:\.min)?\.js(?:[?#]|$)/i],
  },
  {
    slug: "alpinejs",
    name: "Alpine.js",
    category: "js_library",
    scripts: [/alpinejs(?:@[\d.]+)?\/dist\/cdn/i, /alpine(?:\.min)?\.js/i],
    html: [/\bx-data=["']/i],
  },
  {
    slug: "htmx",
    name: "htmx",
    category: "js_library",
    scripts: [/htmx\.org(?:@[\d.]+)?\/dist\/htmx/i, /htmx(?:\.min)?\.js/i],
    html: [/\bhx-(?:get|post|swap|target)=["']/i],
  },
  {
    slug: "threejs",
    name: "Three.js",
    category: "js_library",
    scripts: [/(?:^|\/)three(?:\.module)?(?:\.min)?\.js(?:[?#]|$)/i],
  },
  {
    slug: "gsap",
    name: "GSAP",
    category: "js_library",
    scripts: [/(?:^|\/)gsap(?:\.min)?\.js(?:[?#]|$)/i, /cdnjs\.cloudflare\.com\/ajax\/libs\/gsap\//i],
  },
  {
    slug: "chartjs",
    name: "Chart.js",
    category: "js_library",
    scripts: [/(?:^|\/)chart(?:\.umd)?(?:\.min)?\.js(?:[?#]|$)/i, /cdn\.jsdelivr\.net\/npm\/chart\.js/i],
  },
  {
    slug: "d3js",
    name: "D3.js",
    category: "js_library",
    scripts: [/(?:^|\/)d3(?:\.v\d+)?(?:\.min)?\.js(?:[?#]|$)/i],
  },
  {
    slug: "lodash",
    name: "Lodash",
    category: "js_library",
    scripts: [/(?:^|\/)lodash(?:\.core)?(?:\.min)?\.js(?:[?#]|$)/i],
  },

  // ==================== HOSTING / PAAS (10) ====================
  {
    slug: "vercel",
    name: "Vercel",
    category: "hosting",
    headers: [{ name: "server", pattern: /^vercel$/i }, { name: "x-vercel-id" }],
  },
  {
    slug: "netlify",
    name: "Netlify",
    category: "hosting",
    headers: [{ name: "server", pattern: /^netlify$/i }, { name: "x-nf-request-id" }],
  },
  {
    slug: "cloudflare-pages",
    name: "Cloudflare Pages",
    category: "hosting",
    headers: [{ name: "x-cf-pages" }],
  },
  {
    slug: "github-pages",
    name: "GitHub Pages",
    category: "hosting",
    headers: [{ name: "server", pattern: /^github\.com$/i }, { name: "x-github-request-id" }],
  },
  {
    slug: "render",
    name: "Render",
    category: "hosting",
    headers: [{ name: "x-render-origin-server" }],
  },
  {
    slug: "fly-io",
    name: "Fly.io",
    category: "hosting",
    headers: [{ name: "fly-request-id" }, { name: "server", pattern: /^fly\//i }],
  },
  {
    slug: "heroku",
    name: "Heroku",
    category: "hosting",
    headers: [{ name: "via", pattern: /\bvegur\b/i }],
  },
  {
    slug: "railway",
    name: "Railway",
    category: "hosting",
    headers: [{ name: "server", pattern: /^railway-edge$/i }],
  },
  {
    slug: "aws-s3",
    name: "Amazon S3",
    category: "hosting",
    headers: [{ name: "server", pattern: /^amazons3$/i }, { name: "x-amz-request-id" }],
  },
  {
    slug: "firebase-hosting",
    name: "Firebase Hosting",
    category: "hosting",
    headers: [{ name: "x-firebase-hosting-version" }],
    scripts: [/\/__\/firebase\/[\d.]+\/firebase-/i],
  },

  // ==================== AUTH & MONITORING (7) ====================
  {
    slug: "clerk",
    name: "Clerk",
    category: "auth",
    scripts: [/clerk\.browser\.js/i, /\.clerk\.accounts\.dev/i],
    cookies: [/^__clerk_db_jwt$/i, /^__client_uat$/i],
  },
  {
    slug: "auth0",
    name: "Auth0",
    category: "auth",
    scripts: [/cdn\.auth0\.com\/js\//i],
    cookies: [/^auth0$/i, /^auth0_compat$/i],
  },
  {
    slug: "supabase",
    name: "Supabase",
    category: "auth",
    scripts: [/cdn\.jsdelivr\.net\/npm\/@supabase\/supabase-js/i],
    cookies: [/^sb-[a-z0-9]+-auth-token/i],
  },
  {
    slug: "sentry",
    name: "Sentry",
    category: "monitoring",
    headers: [{ name: "sentry-trace" }],
    scripts: [/browser\.sentry-cdn\.com/i, /js\.sentry-cdn\.com/i],
  },
  {
    slug: "datadog-rum",
    name: "Datadog RUM",
    category: "monitoring",
    scripts: [/datadoghq-browser-agent\.com/i, /datadog-rum/i],
    cookies: [/^_dd_s$/i],
  },
  {
    slug: "intercom",
    name: "Intercom",
    category: "monitoring",
    scripts: [/widget\.intercom\.io\/widget\//i],
    cookies: [/^intercom-id-/i],
  },
  {
    slug: "crisp",
    name: "Crisp",
    category: "monitoring",
    scripts: [/client\.crisp\.chat\/l\.js/i],
  },
];
