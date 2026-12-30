function selectLanguage(language) {
    if (language === "English") {
        document.getElementById("message").innerHTML =
            "Welcome to Cyber Safety Awareness!";
    } 
    else {
        document.getElementById("message").innerHTML =
            "ಸೈಬರ್ ಸುರಕ್ಷತಾ ಜಾಗೃತಿಗೆ ಸ್ವಾಗತ!";
    }
}




function checkQuiz() {

    let score = 0;

    for (let i = 1; i <= 3; i++) {

        let answer = document.querySelector(
            'input[name="q' + i + '"]:checked'
        );

        if (answer && answer.value === "1") {
            score++;
        }
    }

    document.getElementById("result").innerHTML =
        "Your Score: " + score + " / 3";
}