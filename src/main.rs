//password_strength_analyzer.rs

//E. L. H.

//! Tool designed for application in cyber security utilizing 4 methods of 
//! Scoring. the first level of scoring is pass fail and entails de coding
//! password from potential leetspeak variant's and compares it to a 
//! library of frequently used keys. the second level is pass fail on the 
//! length of the key. the third level has 4 possible point receiving one 
//! point for a lowercase letter, upper case letter, special character and
//! number. the final level is multiplying the normalized Shannon entropy 
//! with the finalized score from the third level resulting in a new score 

// Development of Version 1
// began on the: 30/01/2026
// ended on the: 01/02/2026

use std::fs::File;
use std::io;
use std::io::{BufRead, BufReader};
use std::collections::HashMap;
///array for special characters
const SPECIAL: [i32; 34] = [
    20, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 58, 59, 60, 61, 62, 63, 64, 90,
    91, 92, 93, 94, 95, 96, 123, 124, 125, 126,
];

///input to string
fn input_string() -> String {
    let mut i: String = String::new();
    io::stdin()
        .read_line(&mut i)
        //error handeling
        .expect("Failed to read line");
    return i.trim().to_string();
}

///entropy calculation for final score
fn calculate_shannon_entropy(data: &str) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut counts = HashMap::new();
    for c in data.chars() {
        *counts.entry(c).or_insert(0) += 1;
    }

    let total_len = data.chars().count() as f64;
    let mut entropy = 0.0;

    for &count in counts.values() {
        let p = count as f64 / total_len;
        //formula is: H = -sum(p * log2(p))
        entropy -= p * p.log2();
    }

    entropy
}

///leetspeak translator for dictionary checks
fn de_mutate(password: &str) -> String {
    password
        .chars()
        .map(|c| match c.to_ascii_lowercase() {
            '4' | '@' | '^' => 'a',
            '8' | '6' | 'ß' => 'b',
            '3' => 'e',
            '1' | '!' | '|' => 'i',
            '0' => 'o',
            '5' | '$' => 's',
            '7' | '+' => 't',
            '2' => 'z',
            '(' | '[' | '<' => 'c',
            _ => c.to_ascii_lowercase(),
        })
        .collect()
}

///.txt file read for dictionary
fn text_reader(file_path: &str) -> io::Result<Vec<String>> {
    let file = File::open(file_path)?;
    let reader = BufReader::new(file);

    reader.lines().collect()
}

///menu padding
fn ui(text: &str) {
    let padded = format!("{:^40}", text);
    println!("|{}|", padded);
}

fn main() {
    //menu
    let text = "=";
    println!("|{:=^40}|",text);
    ui("Password Strength Checker");
    println!("|{:=^40}|",text);
    ui(" |                  | ");
    ui(" |  Enter Password  | ");
    ui("_V__________________V_");
    let password: String = input_string();
    
    //shannon entropy calultions
    let max_ent: f64 = 97_f64.log2();
    let h = calculate_shannon_entropy(&password);
    let ent = h / max_ent;

    //convert password from leetspeak to english for comparison
    let de_mut = de_mutate(&password);

    //reads bad list and compares list with password
    let bad_list = text_reader("bad_list.txt").expect("Couldnot load bad_list.txt");
    let bad = bad_list.iter().any(|word| de_mut.contains(word));
    
    //fail for flagged word 
    if bad == true {
        ui("Flagged Word");
    } else {
        let character_vector: Vec<char> = password.chars().collect();
        //array to check password strength
        let mut strength_array: [i32; 4] = [0, 0, 0, 0];
        //fail for short passwords
        if character_vector.len() >= 12 {
            for character in character_vector {
                let unicode: i32 = character as i32;
                //tests upper case quantity
                if unicode <= 90 && unicode >= 65 {
                    strength_array[0] = strength_array[0] + 1;
                }
                //tests lower case quantity
                else if unicode <= 122 && unicode >= 97 {
                    strength_array[1] = strength_array[1] + 1;
                }
                //tests number quantity
                else if unicode <= 57 && unicode >= 48 {
                    strength_array[2] = strength_array[2] + 1;
                }
                //tests special quantity
                else if SPECIAL.contains(&unicode) {
                    strength_array[3] = strength_array[3] + 1;
                } else {
                    println!("Non Compatible Character: {}", character);
                }
            }
            //simple character veriation scoring
            let mut strength_score = 0;
            for catagorie in strength_array {
                if catagorie >= 1 {
                    strength_score = strength_score + 1;
                }
            }
            //simple calculator for combined score
            let mut final_score: f64 = 0.0;
            match strength_score {
                1 => final_score = 0.25 * ent,
                2 => final_score = 0.5 * ent,
                3 => final_score = 0.75 * ent,
                4 => final_score = 1.0 * ent,
                _ => println!("Not Found"),
            }
            //pass fail marker
            if  final_score >= 0.5 && final_score <= 0.6125 {
                ui("Pass")
            }
            else if  final_score > 0.6125 && final_score <= 0.75 {
                ui("Good")
            }
            else if  final_score > 0.75 && final_score <= 0.8625 {
                ui("Perfect")
            }
            else if  final_score > 0.8625 && final_score <= 0.975 {
                ui("Unimaginable")
            }
            else if final_score > 0.975 && final_score <= 1.0 {
                ui("Nearly Imposible")
            } else {
                ui("Fail");
            }
            //esily readable score
            final_score = final_score * 10.0;
            let mut score = final_score.round().to_string();
            score = score + "/10";
            ui(&score);
        } else {
            let short = "Too Short ".to_string() + &character_vector.len().to_string() + &" Min 12 Characters".to_string();
            ui(&short);
        }
    }
}
