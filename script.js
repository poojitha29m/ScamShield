
document.addEventListener("DOMContentLoaded", function () {

    const content = document.getElementById("content");
    const charCount = document.getElementById("charCount");
    const scanForm = document.getElementById("scanForm");
    const scanButton = document.getElementById("scanButton");
    const inputTypes = document.querySelectorAll(
        'input[name="input_type"]'
    );

    // Character counter
    if (content && charCount) {
        content.addEventListener("input", function () {
            charCount.textContent =
                content.value.length + " / 10000";
        });
    }

    // Change placeholder based on selected input type
    function updatePlaceholder() {
        const selected = document.querySelector(
            'input[name="input_type"]:checked'
        );

        if (!selected || !content) return;

        const placeholders = {
            SMS: "Paste the suspicious SMS or message here...",
            Email: "Paste the suspicious email content here...",
            URL: "Paste the suspicious website URL here..."
        };

        content.placeholder =
            placeholders[selected.value] || "Enter content to analyze...";
    }

    inputTypes.forEach(function (input) {
        input.addEventListener("change", updatePlaceholder);
    });

    updatePlaceholder();

    // Loading animation during submission
    if (scanForm && scanButton) {
        scanForm.addEventListener("submit", function (event) {

            if (!content.value.trim()) {
                event.preventDefault();
                alert("Please enter content to analyze.");
                return;
            }

            scanButton.disabled = true;
            scanButton.innerHTML =
                "⏳ Analyzing... Please wait";

        });
    }

});
