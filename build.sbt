ThisBuild / scalaVersion := "2.13.14"
ThisBuild / organization := "cl.universidad.lp"
ThisBuild / version      := "0.1.0-SNAPSHOT"

lazy val root = (project in file("."))
  .settings(
    name := "dsl-firewall-scala",
    scalacOptions ++= Seq(
      "-deprecation",
      "-feature",
      "-unchecked",
      "-Xlint"
    ),
    libraryDependencies += "org.scalameta" %% "munit" % "1.0.0" % Test
  )
