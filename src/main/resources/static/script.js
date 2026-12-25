
const generateBtn = document.getElementById("generateBtn");
const copyBtn = document.getElementById("copyBtn");
const passwordInput = document.getElementById("password");

const lengthSlider = document.getElementById("length");
const lengthValue = document.getElementById("lengthValue");

lengthSlider.addEventListener("input", () => {
    lengthValue.textContent = lengthSlider.value;
});

generateBtn.addEventListener("click", async () => {

    const requestData = {
        length: Number(lengthSlider.value),
        uppercase: document.getElementById("uppercase").checked,
        lowercase: document.getElementById("lowercase").checked,
        numbers: document.getElementById("numbers").checked,
        symbols: document.getElementById("symbols").checked,
        excludeAmbiguous: document.getElementById("excludeAmbiguous").checked
    };

    if (!requestData.uppercase &&
        !requestData.lowercase &&
        !requestData.numbers &&
        !requestData.symbols) {
        alert("Please select at least one character option.");
        return;
    }

    try {
        generateBtn.disabled = true;
        generateBtn.textContent = "Generating...";

        const response = await fetch("/api/password/generate", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(requestData)
        });

        if (!response.ok) {
            throw new Error("Password generation failed.");
        }

        const data = await response.json();

        passwordInput.value = data.password;
        const strengthText = document.getElementById("strengthText");
        const strengthFill = document.getElementById("strengthFill");

        strengthText.textContent = "Password Strength: " + data.strength;

        const strengthLevels = {
            "Very weak": 15,
            "Weak": 30,
            "Reasonable": 55,
            "Strong": 80,
            "Very strong": 100
        };

        const strengthColors = {
            "Very weak": "#ff4d4d",
            "Weak": "#ff9933",
            "Reasonable": "#ffd633",
            "Strong": "#4caf50",
            "Very strong": "#00e676"
        };

        strengthFill.style.width = strengthLevels[data.strength] + "%";
        strengthFill.style.backgroundColor = strengthColors[data.strength];

    } catch (error) {
        alert("Something went wrong. Please try again.");
        console.error(error);
    } finally {
        generateBtn.disabled = false;
        generateBtn.textContent = "Generate Password";
    }
});

copyBtn.addEventListener("click", async () => {
    if (!passwordInput.value) {
        alert("Generate a password first!");
        return;
    }

    try {
        await navigator.clipboard.writeText(passwordInput.value);
        copyBtn.textContent = "Copied!";

        setTimeout(() => {
            copyBtn.textContent = "Copy";
        }, 1500);

    } catch (error) {
        alert("Unable to copy password.");
    }
});

const toggleBtn = document.getElementById("toggleBtn");

toggleBtn.addEventListener("click", () => {
    if (passwordInput.type === "password") {
        passwordInput.type = "text";
        toggleBtn.textContent = "Hide";
    } else {
        passwordInput.type = "password";
        toggleBtn.textContent = "Show";
    }
});

const regenerateBtn = document.getElementById("regenerateBtn");

regenerateBtn.addEventListener("click", () => {
    generateBtn.click();
});


const themeToggle = document.getElementById("themeToggle");

themeToggle.addEventListener("click", () => {

    document.body.classList.toggle("light-theme");

    if (document.body.classList.contains("light-theme")) {
        themeToggle.textContent = "🌙 Dark";
    } else {
        themeToggle.textContent = "☀️ Light";
    }

});

