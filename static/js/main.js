document.addEventListener("DOMContentLoaded", function () {
    const form = document.getElementById("analyzeForm");
    const loader = document.getElementById("loaderOverlay");
    const fill = document.getElementById("progressFill");
    const text = document.getElementById("progressText");
    if (form) {
        form.addEventListener("submit", function () {
            loader.style.display = "flex";
            let progress = 0;
            const interval = setInterval(() => {
                if (progress < 100) {
                    progress += Math.floor(Math.random() * 8) + 5;
                    if (progress > 100) progress = 100;
                    fill.style.width = progress + "%";
                    text.innerText = Analyzing... ${progress}%;
                }
            }, 400);
            window.addEventListener("beforeunload", () => clearInterval(interval));
        });
    }
});