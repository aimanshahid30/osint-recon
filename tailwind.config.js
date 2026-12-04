module.exports = {
  content: ["./pages/**/*.{js,jsx}", "./components/**/*.{js,jsx}"],
  theme: { extend: {
    colors: { ink: { 950: "#09131E", 900: "#0D1B2A", 800: "#14263A", 700: "#1E3550", line: "#2A4260" },
              mute: "#8FA3B8", signal: "#F2B544" },
    fontFamily: { sans: ['"IBM Plex Sans"', "system-ui", "sans-serif"], mono: ['"IBM Plex Mono"', "ui-monospace", "monospace"] },
  } },
  plugins: [],
};
