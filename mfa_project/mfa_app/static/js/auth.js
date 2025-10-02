document.getElementById("loginForm").addEventListener("submit", function(e) {
    e.preventDefault();

    const formData = new FormData(e.target);
    const data = {
        username: formData.get("username"),
        password: formData.get("password")
    };

    fetch("/api/login/", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(data)
    })
    .then(res => res.json())
    .then(response => {
        console.log("Login Response:", response);

        if (response.prompt_enable_mfa) {
            window.location.href = "/mfa-setup/";
        } else if (response.mfa_required) {
            window.location.href = "/mfa-verify/";
        } else if (response.access && response.refresh) {
            localStorage.setItem("access", response.access);
            localStorage.setItem("refresh", response.refresh);
            window.location.href = "/dashboard/";
        } else {
            document.getElementById("response").innerText = response.detail || "Login failed!";
        }
    });
});
