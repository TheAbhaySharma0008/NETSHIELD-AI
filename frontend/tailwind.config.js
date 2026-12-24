// The Tailwind settings live in tailwind.config.cjs (CommonJS), because this
// package is an ES module ("type": "module") and module.exports fails here.
import config from './tailwind.config.cjs';
export default config;
