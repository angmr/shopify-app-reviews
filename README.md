# Shopify store Reviews

Custom Shopify product reviews for a custom store theme. A Cloudflare Worker writes reviews through the Shopify Admin API. Liquid reads published reviews from the product. This repository contains the Worker and a theme integration. Shopify app registration, store data, credentials and Cloudflare resources are managed separately.

## Local checks

Use Node.js 24 and run `node --test` from the repository root. Tests use synthetic requests without Shopify credentials. Run `npm install` for Wrangler and commit the resulting lockfile after reviewing it. Use a development store for integration tests.

## Store setup

1. Configure and install a custom Shopify app for your store with client credentials access. The Worker uses read_metaobjects, write_metaobjects, read_products, write_products, read_files and write_files. Keep credentials in Worker secrets.
2. Define a publishable, storefront-readable `review` metaobject with single-line text fields `name` and `score` (e.g. 5/5), multiline `body` and optional single image file reference `image`.
3. Define product metafield `custom.reviews` as a list of references to that definition. Preserve existing entries.

## Worker setup

Set a unique Worker name, SHOP (myshopify.com hostname) and ALLOWED_ORIGIN (comma-separated storefront origins including https, without trailing slashes) in wrangler.toml. Review the API version before deploying. Run from the repository root.

~~~sh
npx wrangler login
npx wrangler secret put CLIENT_ID
npx wrangler secret put CLIENT_SECRET
npm run deploy
~~~

For local development use an ignored .dev.vars file and `npm run dev`. Local requests with real credentials can write to the configured store.

## Theme integration

Copy the two files under theme/ to the matching sections/ and snippets/ folders of a development theme. Merge the reviews entry in examples/product.reviews.json into the existing product template's sections object and insert reviews once in its order array. Preserve all other sections. For an existing FIAB installation keep the saved settings and update only the submission endpoint.

Set review_endpoint to the deployed Worker URL for testing or /apps/reviews for the configured proxy. Leave write_url blank to use the form. The example uses a manual rating label. Adjust it before publishing. The count defaults to the section total. The FIAB theme supplies global fonts, --fiab-font-mono, --fiab-section-gap, CTA and pagination styles in assets/styles.css. Other themes need equivalent styles. A gallery link can target #reviews.

## Before accepting public submissions

- AUTO_PUBLISH is false. Approve drafts under Content > Metaobjects > Review by making them active. Uploaded files may be public even while the review is a draft.
- REQUIRE_VERIFIED_BUYER is false. Direct requests can submit without proof of identity. For signed requests configure a Shopify app proxy at /apps/reviews targeting the Worker, set PROXY_SECRET with `npx wrangler secret put PROXY_SECRET` using the app secret, and update the section endpoint.
- For buyer verification grant read_orders, read_customers and write_customers, configure the customer metafield custom.reviewed_products as a private list of product references, enable REQUIRE_VERIFIED_BUYER and redeploy. The query checks up to 50 accessible paid orders and 50 line items per order.
- RATE_PER_DAY is inactive until you create a KV namespace with `npx wrangler kv namespace create REVIEW_RATE`, configure its binding and ID in wrangler.toml, and redeploy.

## Integration check

Run `shopify theme check --path theme-live` from the parent of the complete FIAB theme after merging. Preview a product on desktop and mobile. Sign in, submit a review with at least 20 characters and an optional image, confirm it appears as a draft, publish it and reload the product. Check signed-out and ineligible customers separately when buyer verification is enabled.
