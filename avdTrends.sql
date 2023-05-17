create table `cve_trends`.`avdTrends` (
`id` INT AUTO_INCREMENT PRIMARY KEY NOT NULL,
`vul_des` TEXT,
`advice` TEXT,
`reference` varchar(400),
`cwe` varchar(100),
`avd` varchar(30) UNIQUE NOT NULL,
`cve_id` varchar(30),
`created_time` DATE
);
