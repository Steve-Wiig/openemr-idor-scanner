<?php
require_once("../../globals.php");

class ORDataObject
{
    public function persist() {}
}

class FormBraceGEntity extends ORDataObject
{
    public $id;
    function __construct($id = null) { $this->id = $id; }
}

class C_FormBraceGController extends Controller
{
    public $form;
    function default_action_process()
    {
        $note = "}";
        $this->form = new FormBraceGEntity($_POST['id']);
        parent::populate_object($this->form);
        EncounterFormAccess::assertFormBelongsToSessionPatient($_POST['id']);
        $this->form->persist();
    }
}

$c = new C_FormBraceGController();
echo $c->default_action_process();

