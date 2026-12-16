/** Palette: warm off-white, hairline borders, near-black ink and one calm blue accent.
 *  Meaning colours (ok / bad / warn) are used only for status. */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        ground: '#FAFAF9', panel: '#FFFFFF', ink: '#18181B', muted: '#71717A', rule: '#E8E8E6',
        steel: '#3556B5', tag: '#E9B949', ok: '#2F7D5B', bad: '#C0453A', warn: '#A8741A', net: '#6B5BC4',
      },
      fontFamily: { sans: ['"IBM Plex Sans"', 'system-ui', 'sans-serif'], mono: ['"IBM Plex Mono"', 'ui-monospace', 'monospace'] },
    },
  },
  plugins: [],
}
