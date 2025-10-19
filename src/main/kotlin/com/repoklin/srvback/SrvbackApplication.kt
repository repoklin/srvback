package com.repoklin.srvback

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.runApplication

@SpringBootApplication
class SrvbackApplication

fun main(args: Array<String>) {
    runApplication<SrvbackApplication>(*args)
}
