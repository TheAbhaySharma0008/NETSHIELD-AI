// PostCSS runs Tailwind and Autoprefixer when the dashboard is built (npm run build).
// This file was an empty placeholder, so Tailwind never ran and pages had no styling.
export default {
  plugins: {
    tailwindcss: { config: './tailwind.config.cjs' },
    autoprefixer: {},
  },
};
