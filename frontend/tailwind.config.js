/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        surface: {
          DEFAULT: '#090D16',
          card: '#111827',
          elevated: '#1E293B',
        },
        ink: {
          DEFAULT: '#F8FAFC',
          muted: '#CBD5E1',
        },
      },
    },
  },
  plugins: [],
};
