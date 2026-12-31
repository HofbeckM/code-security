#!/usr/bin/env node
'use strict';

// depcheck 1.x calls the v7 callable API. Modern minimatch exports it by name.
// Keep named exports available to other callers in this isolated CLI process.
const resolved = require.resolve('minimatch');
const modern = require('minimatch');
if (typeof modern.minimatch !== 'function') {
  throw new TypeError('Unsupported minimatch API');
}
require.cache[resolved].exports = Object.assign(modern.minimatch, modern);
require('depcheck/bin/depcheck.js');
