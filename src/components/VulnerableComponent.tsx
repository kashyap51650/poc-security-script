import React, { useEffect, useState } from "react";

// 1️⃣ Hardcoded secret (should trigger gitleaks)
const API_KEY = "sk_test_51L8ZlO9dFakeSecretKey1234567890";

// 2️⃣ Insecure HTTP request (should trigger grep check)
const API_URL = "http://example.com/api/data";

export default function VulnerableComponent() {
  const [data, setData] = useState("");
  const userInput = "<img src=x onerror=alert('XSS!') />"; // 3️⃣ XSS vector

  useEffect(() => {
    // 4️⃣ Insecure fetch (HTTP instead of HTTPS)
    fetch(API_URL)
      .then((res) => res.text())
      .then((text) => setData(text));

    // 5️⃣ Sensitive data in localStorage (should trigger grep check)
    localStorage.setItem("password", "supersecret123");
  }, []);

  return (
    <div>
      <h2>Vulnerable Component</h2>

      {/* 6️⃣ Dangerous HTML rendering */}
      <div dangerouslySetInnerHTML={{ __html: userInput }} />

      <p>Data from API: {data}</p>
    </div>
  );
}
