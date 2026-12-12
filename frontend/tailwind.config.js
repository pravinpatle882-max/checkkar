/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "monospace"],
      },
      colors: {
        cyber: {
          bg: "#050914",
          surface: "#0b1222",
          card: "#0f172a",
          cyan: "#06b6d4",
        },
      },
      boxShadow: {
        glow: "0 0 24px -4px rgba(6, 182, 212, 0.22)",
        "glow-sm": "0 0 12px -2px rgba(6, 182, 212, 0.2)",
      },
    },
  },
  plugins: [],
};
